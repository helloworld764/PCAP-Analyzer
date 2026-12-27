"""PCAP Analyzer: офлайн-разбор Ethernet II / IPv4 / DNS A / TCP / HTTP 1.x.

Запуск: python analyzer.py captures/site-up.pcap --host panel.lab.test
Зависимости: Python 3.10+ и Scapy. При запуске без --host видны все события.
Полные пакеты не накапливаются. Для позднего отбора по Host храним метаданные.
Нет сборки потоков TCP и фрагментов IP; HTTP разбирается на порту 80.
"""

import argparse
import re
import struct
import sys
from collections import defaultdict, deque
from dataclasses import dataclass, field
from decimal import Decimal
from pathlib import Path

from scapy.error import Scapy_Exception
from scapy.layers.dns import DNS
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

# Первые четыре байта определяют порядок байтов и точность времени.
PCAP_MAGIC = {
    bytes.fromhex("d4 c3 b2 a1"): ("<", 1_000_000),
    bytes.fromhex("a1 b2 c3 d4"): (">", 1_000_000),
    bytes.fromhex("4d 3c b2 a1"): ("<", 1_000_000_000),
    bytes.fromhex("a1 b2 3c 4d"): (">", 1_000_000_000),
}
MAX_FRAME = 16 * 1024 * 1024
METHODS = {b"GET", b"HEAD", b"POST", b"PUT", b"PATCH", b"DELETE", b"OPTIONS", b"TRACE", b"CONNECT"}
VERSIONS = {b"HTTP/1.0", b"HTTP/1.1"}
MASK = 0xFFFFFFFF


class CaptureError(Exception):
    """Файл целиком или его очередная запись не читается."""


def read_frames(stream):
    """Читаем по одному кадру. Обрыв записи не считаем обычным концом файла."""
    magic = stream.read(4)
    if magic == bytes.fromhex("0a 0d 0d 0a"):
        raise CaptureError("это PCAPNG. Сохрани копию в формате PCAP через Wireshark.")
    if magic not in PCAP_MAGIC:
        raise CaptureError("сигнатура классического PCAP не найдена.")
    endian, units = PCAP_MAGIC[magic]
    header = stream.read(20)
    if len(header) != 20:
        raise CaptureError("неполный заголовок PCAP (нужно 24 байта).")

    major, minor, _, _, snaplen, linktype = struct.unpack(endian + "HHIIII", header)
    if (major, minor) != (2, 4) or snaplen == 0:
        raise CaptureError("некорректный заголовок или неподдерживаемая версия PCAP.")
    if linktype & 0xFFFF != 1:
        raise CaptureError("поддерживается только Ethernet (LINKTYPE_ETHERNET).")

    number = 0
    while True:
        record = stream.read(16)
        if not record:
            return
        number += 1
        if len(record) != 16:
            raise CaptureError(f"оборван заголовок кадра №{number}.")
        seconds, fraction, captured, original = struct.unpack(endian + "IIII", record)
        if fraction >= units or captured > snaplen or captured > original or captured > MAX_FRAME:
            raise CaptureError(f"некорректное время или длина кадра №{number}.")
        data = stream.read(captured)
        if len(data) != captured:
            raise CaptureError(f"кадр №{number} оборван: прочитано {len(data)} из {captured} байт.")
        timestamp = Decimal(seconds) + Decimal(fraction) / units
        yield number, timestamp, data, captured < original


def domain_name(value):
    """Нормализуем имя, но не выводим управляющие символы или части URL."""
    if isinstance(value, bytes):
        value = value.decode("ascii", errors="backslashreplace")
    name = value.strip().lower().removesuffix(".")
    if not name or len(name) > 253:
        return None
    if not all(re.fullmatch(r"[a-z0-9_-]{1,63}", part) for part in name.split(".")):
        return None
    return name


def http_host(value):
    value = value.strip()
    if value.count(b":") == 1:
        value, port = value.rsplit(b":", 1)
        if not port.isdigit() or len(port) > 5 or int(port) > 65535:
            return None
    return domain_name(value)


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description="PCAP Analyzer — офлайн-анализ DNS, TCP и HTTP в классическом PCAP.",
        epilog="Пример: python analyzer.py captures/site-down.pcap --host panel.lab.test",
    )
    parser.add_argument("file", type=Path, help="Путь к локальному файлу PCAP")
    parser.add_argument("--host", metavar="NAME", help="Домен для отбора событий и попыток")
    args = parser.parse_args(argv)
    if args.host is not None:
        args.host = domain_name(args.host)
        if args.host is None:
            parser.error("после --host нужно указать имя домена без схемы, пути и порта")
    return args


@dataclass
class Event:
    number: int
    time: Decimal
    text: str
    syn: int | None = None  # Для TCP-кадров домен уточняется после чтения Host.
    name: str | None = None  # Для DNS и HTTP имя известно сразу.


@dataclass
class Request:
    number: int
    method: str
    host: str | None
    status: int | None = None
    response: int | None = None
    incomplete: int | None = None


@dataclass
class Attempt:
    number: int
    time: Decimal
    client: tuple
    server: tuple
    client_seq: int
    dns: dict
    syn_ack: int | None = None
    server_seq: int | None = None
    ack: int | None = None
    rst: int | None = None
    closed: bool = False
    fins: set = field(default_factory=set)
    hosts: dict = field(default_factory=dict)
    requests: list = field(default_factory=list)
    queue: deque = field(default_factory=deque)
    partial: list = field(default_factory=list)
    seen_http: set = field(default_factory=set)


def attempt_matches_host(attempt, target):
    if target is None:
        return True
    if attempt.hosts:
        return target in attempt.hosts
    return len(attempt.dns) == 1 and target in attempt.dns


def ambiguous(attempt, target):
    return not attempt.hosts and len(attempt.dns) > 1 and target in attempt.dns


def parse_http(data, is_request):
    """Только стартовая строка из одного сегмента. URL и тело в отчёт не попадают."""
    line, separator, rest = data.partition(b"\r\n")
    if not separator:
        prefixes = [m + b" " for m in METHODS] if is_request else [b"HTTP/1."]
        if any(data.startswith(p) or p.startswith(data) for p in prefixes):
            return "partial", None, None
        return None

    parts = line.split(b" ", 2)
    if is_request:
        if len(parts) != 3 or parts[0] not in METHODS or not parts[1] or parts[2] not in VERSIONS:
            return None
        host = None
        headers, complete, _ = rest.partition(b"\r\n\r\n")
        lines = headers.split(b"\r\n")
        if not complete:
            lines.pop()  # Не используем оборванный заголовок Host.
        for header in lines:
            if not header:
                break
            field_name, colon, value = header.partition(b":")
            if colon and field_name.lower() == b"host":
                host = http_host(value)
                break
        return "request", parts[0].decode("ascii"), host

    if len(parts) >= 2 and parts[0] in VERSIONS and len(parts[1]) == 3 and parts[1].isdigit():
        code = int(parts[1])
        if 100 <= code <= 599:
            return "response", code, None
    return None


class Analyzer:
    def __init__(self):
        self.count = 0
        self.time = Decimal(0)
        self.events = []
        self.pending = {}
        self.dns_answers = defaultdict(dict)
        self.attempts = {}
        self.flows = {}
        self.orphan_http = defaultdict(deque)
        self.incomplete = 0

    def event(self, text, *, syn=None, name=None):
        # Сохраняем только метаданные события, не пакет и не его содержимое.
        self.events.append(Event(self.count, self.time, text, syn, name))

    def read(self, stream):
        for number, timestamp, data, truncated in read_frames(stream):
            self.count = number
            self.time = timestamp
            if truncated:
                self.incomplete += 1
            if len(data) < 14 or data[12:14] != b"\x08\x00":
                continue
            try:
                packet = Ether(data)
                ip = packet.payload
                if not isinstance(ip, IP) or ip.version != 4 or ip.ihl < 5:
                    continue
                if ip.frag or ip.flags.MF:
                    if not truncated:
                        self.incomplete += 1
                    continue  # Фрагменты IPv4 не собираем.
                if isinstance(ip.payload, TCP):
                    self.handle_tcp(ip, ip.payload)
                elif isinstance(ip.payload, UDP):
                    udp = ip.payload
                    if 53 in (udp.sport, udp.dport) and isinstance(udp.payload, DNS):
                        self.handle_dns(ip, udp, udp.payload)
            except (
                Scapy_Exception,
                ValueError,
                TypeError,
                IndexError,
                AttributeError,
                struct.error,
                OverflowError,
                RecursionError,
            ):
                self.incomplete += 1
                self.event("не удалось разобрать пакет, данных недостаточно")

    def handle_dns(self, ip, udp, dns):
        if dns.opcode != 0:
            return
        src, dst = (ip.src, udp.sport), (ip.dst, udp.dport)
        client, server = (dst, src) if dns.qr else (src, dst)
        if server[1] != 53:
            return
        if dns.qdcount != 1 or len(dns.qd) != 1:
            self.event("DNS: не удалось определить единственный вопрос")
            return
        question = dns.qd[0]
        if getattr(question, "qtype", None) != 1 or getattr(question, "qclass", None) != 1:
            return
        name = domain_name(question.qname)
        if name is None:
            self.event("DNS: имя не распознано")
            return

        key = (client, server, dns.id, name, question.qtype, question.qclass)
        if not dns.qr:
            previous = self.pending.setdefault(key, self.count)
            repeat = f", повтор запроса №{previous}" if previous != self.count else ""
            self.event(f"DNS-запрос для {name}, ID={dns.id:#06x}{repeat}", name=name)
            return

        request = self.pending.pop(key, None)
        link = f"ответ на кадр №{request}" if request is not None else "запрос в записи не найден"
        records = dns.an
        answers_ok = len(records) == dns.ancount and all(
            hasattr(r, "type")
            and hasattr(r, "rclass")
            and hasattr(r, "rrname")
            and (r.type != 1 or (hasattr(r, "ttl") and isinstance(getattr(r, "rdata", None), str)))
            for r in records
        )
        if dns.tc:
            result = "ответ усечён, данных недостаточно"
        elif not answers_ok:
            result = "не удалось разобрать DNS-ответ, данных недостаточно"
        elif dns.rcode == 3:
            result = "NXDOMAIN — доменное имя не существует"
        elif dns.rcode != 0:
            result = f"ошибка DNS, rcode={dns.rcode}"
        else:
            addresses = []
            for record in records:
                if record.type != 1 or record.rclass != 1:
                    continue
                if domain_name(record.rrname) != name:
                    continue
                addresses.append(record.rdata)
                if request is not None:
                    pair = (client[0], record.rdata)
                    self.dns_answers[pair][name] = (self.count, self.time, record.ttl)
            result = (
                "IPv4: " + ", ".join(addresses)
                if addresses
                else "в ответе нет прямых A-записей для имени"
            )
        self.event(f"DNS-ответ, {link}, {result} ({name})", name=name)

    def handle_tcp(self, ip, tcp):
        src, dst = (ip.src, tcp.sport), (ip.dst, tcp.dport)
        flags = str(tcp.flags)
        direct = (src, dst)
        reverse = (dst, src)
        number = self.count

        if "S" in flags and "A" not in flags and "R" not in flags:
            old = self.flows.get(direct)
            if old and not old.closed and old.client_seq == tcp.seq:
                self.event(f"повтор SYN из кадра №{old.number}", syn=old.number)
                return

            domains = self.dns_answers.get((ip.src, ip.dst), {})
            # Снимок на момент SYN: более поздний ответ не меняет старую попытку.
            candidates = {name: info for name, info in domains.items() if info[1] <= self.time}
            attempt = Attempt(number, self.time, src, dst, tcp.seq, candidates)
            self.flows[direct] = attempt
            self.attempts[number] = attempt
            self.orphan_http.pop(direct, None)
            self.event(f"SYN, {ip.src}:{tcp.sport} → {ip.dst}:{tcp.dport}", syn=number)
            return

        attempt = self.flows.get(direct) or self.flows.get(reverse)
        if attempt is not None and not attempt.closed:
            syn = attempt.number
            from_client = src == attempt.client
            client_next = (attempt.client_seq + 1) & MASK
            if "R" in flags:
                if attempt.ack is not None:
                    text = f"RST после установления соединения, SYN №{syn}"
                elif not from_client and "A" in flags and tcp.ack == client_next:
                    text = f"RST, ACK на SYN №{syn} — соединение отклонено"
                elif from_client and attempt.syn_ack is not None:
                    text = f"клиент отправил RST до завершения рукопожатия, SYN №{syn}"
                else:
                    self.event("RST не удалось сопоставить с SYN", syn=syn)
                    return
                attempt.rst = number
                attempt.closed = True
                self.event(text, syn=syn)
                return

            if "S" in flags and "A" in flags and not from_client and tcp.ack == client_next:
                if attempt.syn_ack is None:
                    attempt.syn_ack = number
                    attempt.server_seq = tcp.seq
                    self.event(f"SYN, ACK на SYN №{syn} — ждём ACK клиента", syn=syn)
                elif attempt.server_seq == tcp.seq:
                    self.event(f"повтор SYN, ACK из кадра №{attempt.syn_ack}", syn=syn)
                return

            if (
                from_client
                and "A" in flags
                and "S" not in flags
                and attempt.syn_ack is not None
                and attempt.ack is None
                and tcp.seq == client_next
                and tcp.ack == ((attempt.server_seq + 1) & MASK)
            ):
                attempt.ack = number
                self.event(
                    f"TCP-соединение установлено. Кадры: {syn}, {attempt.syn_ack}, {number}",
                    syn=syn,
                )

            if "F" in flags:
                attempt.fins.add(src)
                attempt.closed = len(attempt.fins) == 2

        if 80 not in (tcp.sport, tcp.dport) or not tcp.payload or "R" in flags:
            return
        if attempt is not None and attempt.closed and "F" not in flags:
            return

        # Не включаем Ethernet padding в данные HTTP.
        size = ip.len - 4 * (ip.ihl + tcp.dataofs)
        if size <= 0:
            return
        data = bytes(tcp.payload)[:size]
        request = tcp.dport == 80
        parsed = parse_http(data, request)
        if parsed is None:
            return
        flow = direct if request else reverse
        if attempt is not None and (attempt.client, attempt.server) != flow:
            return
        if attempt is not None:
            segment = (request, tcp.seq, len(data))
            if segment in attempt.seen_http:
                return
            attempt.seen_http.add(segment)
        self.handle_http(flow, attempt, request, parsed)

    def handle_http(self, flow, attempt, is_request, parsed):
        kind, value, host = parsed
        if attempt is None:
            syn = None
            queue = self.orphan_http[flow]
        else:
            syn = attempt.number
            queue = attempt.queue

        if kind == "partial":
            label = "запроса" if is_request else "ответа"
            text = f"неполная стартовая строка HTTP-{label}, данных недостаточно"
            if attempt is not None:
                attempt.partial.append(self.count)
            if not is_request and queue:
                current = queue.popleft()
                current.incomplete = self.count
                host = current.host
            self.event(text, syn=syn, name=host)
            return

        if kind == "request":
            current = Request(self.count, value, host)
            queue.append(current)
            if attempt is not None:
                attempt.requests.append(current)
                if host:
                    attempt.hosts.setdefault(host, self.count)
            self.event(f"HTTP-запрос {value}, Host: {host or 'не определён'}", syn=syn, name=host)
            return

        # Промежуточный ответ не снимает запрос из очереди.
        status = value
        if queue and (200 <= status <= 599 or status == 101):
            current = queue.popleft()
            current.status = status
            current.response = self.count
            self.event(
                f"HTTP {status} — ответ на {current.method} для {current.host or 'неизвестного хоста'} "
                f"из кадра №{current.number}",
                syn=syn,
                name=current.host,
            )
        else:
            host = queue[0].host if queue and status < 200 else None
            self.event(f"HTTP-ответ, код {status}", syn=syn, name=host)

    def report(self, target=None):
        # Решение об отборе принимаем после разбора: Host приходит позже SYN.
        selected = {
            number: attempt
            for number, attempt in self.attempts.items()
            if attempt_matches_host(attempt, target)
        }
        uncertain = [
            number
            for number, attempt in self.attempts.items()
            if target and ambiguous(attempt, target)
        ]
        shown = 0
        for event in self.events:
            if target is not None:
                if event.name is not None:
                    if event.name != target:
                        continue
                elif event.syn not in selected:
                    continue
            print(f"Кадр №{event.number}: {event.text}")
            shown += 1

        for key, number in self.pending.items():
            name = key[3]
            if target is None or name == target:
                print(f"Кадр №{number}: для {name} соответствующий DNS-ответ в записи не найден")
        for queue in self.orphan_http.values():
            for request in queue:
                if target is None or request.host == target:
                    print_request_result(request)

        for number in uncertain:
            print(
                f"\nSYN №{number}: не удалось однозначно связать попытку с {target} — "
                "для IP найдено несколько DNS-имён, а HTTP Host в записи нет."
            )

        if selected:
            print("\nИтоги TCP:")
            for attempt in selected.values():
                print_attempt_summary(attempt, target)
        elif target and not uncertain:
            if not shown:
                print(f"Совпадений для {target} в записи не найдено.")
            else:
                print(f"TCP-попыток для {target} в записи не найдено.")
        elif target is None and not shown:
            print("Подходящих событий DNS, TCP или HTTP в записи не найдено.")

        if self.incomplete:
            print(f"Кадров с ограниченным разбором или усечением: {self.incomplete}.")
        print(f"Всего кадров: {self.count}")


def tcp_result(attempt):
    if attempt.ack is not None:
        text = f"Соединение установлено, ACK в кадре №{attempt.ack}"
        if attempt.rst is not None:
            text += f"; затем сброс соединения, RST в кадре №{attempt.rst}"
        return text
    if attempt.rst is not None:
        if attempt.syn_ack is not None:
            return f"После SYN, ACK №{attempt.syn_ack} получен RST в кадре №{attempt.rst} до завершения рукопожатия"
        return f"Соединение отклонено, RST в кадре №{attempt.rst}"
    if attempt.syn_ack is not None:
        return f"SYN, ACK в кадре №{attempt.syn_ack}. Завершающий ACK клиента в записи не найден"
    return "Ответ на SYN в записи не найден"


def ttl_note(delay, ttl):
    if delay < 0:
        return "по времени захвата DNS-ответ позже SYN"
    if ttl == 0:
        return "не кэшировать"
    if delay >= ttl:
        return "к моменту SYN срок кэширования истёк"
    return "на момент SYN срок кэширования не истёк"


def print_request_result(request):
    if request.response is not None:
        result = f"HTTP {request.status} в кадре №{request.response}"
    elif request.incomplete is not None:
        result = f"неполная строка HTTP-ответа в кадре №{request.incomplete}, код не определён"
    else:
        result = "итоговый HTTP-ответ в записи не найден"
    print(f"    Итог: запрос №{request.number} → {result}")


def print_attempt_summary(attempt, target=None):
    client_ip, client_port = attempt.client
    server_ip, server_port = attempt.server
    result = tcp_result(attempt)
    print(
        f"SYN №{attempt.number}: {client_ip}:{client_port} → {server_ip}:{server_port} — {result}"
    )

    domains = attempt.dns
    if not domains:
        print("    DNS: подходящий ответ в записи не найден")
    elif len(domains) > 1:
        print("    DNS: несколько возможных доменов для одного IP")
    elif not attempt.hosts:
        print("    Связь с доменом предположительная: только по DNS и IP.")

    for name, (dns_number, dns_time, ttl) in domains.items():
        if target is not None and name != target:
            continue
        delay = attempt.time - dns_time
        print(
            f"    DNS: {name}, ответ в кадре №{dns_number}, "
            f"до SYN: {delay:.6f} с, TTL={ttl} с — {ttl_note(delay, ttl)}"
        )

    for host, frame in attempt.hosts.items():
        if target is not None and host != target:
            continue
        print(f"    HTTP Host: {host}, кадр №{frame}")
        if not domains:
            print("    Имя известно только из HTTP Host")
        elif host in domains:
            print(f"    Host совпадает с именем из DNS-ответа №{domains[host][0]}")
        else:
            print("    Host не совпадает ни с одним найденным DNS-именем")

    # Не показываем запросы другого Host даже в выбранном TCP-соединении.
    for request in attempt.requests:
        if target is not None and attempt.hosts and request.host != target:
            continue
        print_request_result(request)

    if not attempt.requests:
        print(f"    Итог: TCP — {result}")
    if attempt.partial:
        frames = ", ".join(str(n) for n in attempt.partial)
        print(f"    HTTP: неполная стартовая строка, данных недостаточно (кадры: {frames})")
    elif attempt.ack is not None and server_port == 80 and not attempt.requests:
        print("    HTTP-запрос в записи не найден.")
    elif server_port == 443:
        print("    HTTPS: анализируется только TCP, содержимое не расшифровывается.")


def main(argv=None):
    args = parse_args(argv)
    analyzer = Analyzer()
    try:
        if not args.file.is_file():
            raise CaptureError("по указанному пути нет обычного файла или он недоступен.")
        with args.file.open("rb") as stream:
            analyzer.read(stream)
    except (OSError, CaptureError, Scapy_Exception) as error:
        if analyzer.count:
            print(f"Файл: {args.file}\nЧастичный отчёт — анализ не завершён.")
            analyzer.report(args.host)
        print(f"Ошибка чтения PCAP {args.file}: {error}", file=sys.stderr)
        return 1

    print(f"Файл: {args.file}")
    print("Сигнатура классического PCAP распознана.")
    if args.host is not None:
        print(f"Хост: {args.host}")
    analyzer.report(args.host)
    return 0


if __name__ == "__main__":
    sys.exit(main())
