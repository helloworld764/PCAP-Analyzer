"""Локальные тесты PCAP Analyzer. Не требуют сети, sudo или готовой папки captures."""

import struct

import pytest
from scapy.layers.dns import DNS, DNSQR, DNSRR
from scapy.layers.inet import IP, TCP, UDP
from scapy.layers.l2 import Ether

import analyzer

NAME = "panel.lab.test"
OTHER = "other.lab.test"
CLIENT = "192.0.2.10"
SERVER = "192.0.2.80"
RESOLVER = "192.0.2.53"
HEADER = struct.pack("<IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)


def ethernet():
    return Ether(src="02:00:00:00:00:01", dst="02:00:00:00:00:02")


def capture(path, packets, tail=b""):
    with path.open("wb") as stream:
        stream.write(HEADER)
        for i, packet in enumerate(packets):
            data = bytes(packet)
            stream.write(struct.pack("<IIII", 1700000000 + i, 0, len(data), len(data)))
            stream.write(data)
        stream.write(tail)


def dns_pair(name=NAME, addresses=(SERVER,), rcode=0, client=CLIENT):
    question = DNSQR(qname=name)
    answers = [DNSRR(rrname=name, ttl=3, rdata=ip) for ip in addresses]
    query = ethernet() / IP(src=client, dst=RESOLVER) / UDP(sport=31500, dport=53)
    reply = ethernet() / IP(src=RESOLVER, dst=client) / UDP(sport=53, dport=31500)
    return [
        query / DNS(id=1337, qd=question),
        reply / DNS(id=1337, qr=1, qd=question, an=answers, rcode=rcode),
    ]


def tcp(flags, seq, ack, data=b"", back=False, port=45000):
    a, b = (CLIENT, port), (SERVER, 80)
    src, dst = (b, a) if back else (a, b)
    packet = (
        ethernet()
        / IP(src=src[0], dst=dst[0])
        / TCP(sport=src[1], dport=dst[1], flags=flags, seq=seq, ack=ack)
    )
    return packet / data if data else packet


def handshake():
    return [tcp("S", 100, 0), tcp("SA", 500, 101, back=True), tcp("A", 101, 501)]


def get(host=NAME):
    return (
        f"GET /?key=SECRET HTTP/1.1\r\nHost: {host}\r\n"
        "Cookie: user=SECRET\r\nAuthorization: Bearer SECRET\r\n\r\n"
    ).encode()


def response(status=200):
    return f"HTTP/1.1 {status} Test\r\nContent-Length: 0\r\n\r\n".encode()


def http(status=200, host=NAME):
    request = get(host)
    return [
        tcp("PA", 101, 501, request),
        tcp("PA", 501, 101 + len(request), response(status), back=True),
    ]


@pytest.fixture
def run(tmp_path, capsys):
    def check(packets, target=None, tail=b"", code=0):
        file = tmp_path / "input.pcap"
        capture(file, packets, tail)
        args = [str(file)] if target is None else [str(file), "--host", target]
        assert analyzer.main(args) == code
        out, err = capsys.readouterr()
        if code == 0:
            assert not err
            assert f"Всего кадров: {len(packets)}" in out
        assert "SECRET" not in out + err
        return out

    return check


@pytest.mark.parametrize("status", [200, 404, 500])
def test_http_status(run, status):
    out = run(dns_pair() + handshake() + http(status), "Panel.Lab.Test.")
    assert "ACK в кадре №5" in out
    assert "ответ в кадре №2" in out
    assert f"Итог: запрос №6 → HTTP {status} в кадре №7" in out


def test_dns_filter(run):
    packets = dns_pair("missing.lab.test", (), 3)
    assert "NXDOMAIN" in run(packets, "missing.lab.test")
    text = run(packets, NAME)
    assert "NXDOMAIN" not in text and "missing.lab.test" not in text
    assert "Кадр №" not in text
    assert "не найден" in run(packets[:1], "missing.lab.test")
    assert "Кадр №" not in run(packets[:1], NAME)
    assert "нет прямых A" in run(dns_pair(addresses=()))


def test_shared_ip_and_tcp_frame_numbers(run):
    packets = dns_pair() + dns_pair(OTHER) + handshake()
    out = run(packets, NAME)
    assert "не удалось однозначно" in out and "Итоги TCP:" not in out
    assert OTHER not in out
    packets += http(host="Panel.Lab.Test.:80")
    out = run(packets, NAME)
    assert "Кадр №5: SYN" in out and "Кадр №9: HTTP 200" in out
    assert "DNS-ответа №2" in out and OTHER not in out
    out = run(packets, OTHER)
    assert NAME not in out and "SYN №5" not in out and "HTTP 200" not in out
    assert "Кадр №4: DNS-ответ" in out
    assert NAME in run(packets) and OTHER in run(packets)


def test_separate_attempts(run):
    first = [tcp("S", 40, 0, port=40100), tcp("RA", 0, 41, back=True, port=40100)]
    out = run(dns_pair() + first + dns_pair() + handshake() + http(), NAME)
    assert "SYN №3:" in out and "RST в кадре №4" in out
    assert "SYN №7:" in out and "запрос №10 → HTTP 200 в кадре №11" in out
    assert "предположительная" in out


def test_dns_client_and_multiple_addresses(run):
    packets = dns_pair(addresses=("192.0.2.81", SERVER)) + handshake()
    assert "SYN №3:" in run(packets, NAME)
    assert "Итоги TCP" not in run(dns_pair(client="192.0.2.11") + handshake(), NAME)


def test_no_dns_and_no_syn(run):
    assert "только из HTTP Host" in run(handshake() + http(), NAME)
    assert "HTTP 200" in run(http(), NAME)
    assert "HTTP 200" not in run(http(), OTHER)


def test_two_hosts_one_connection(run):
    first, answer = http()
    req = tcp("PA", 101 + len(get()), 501 + len(response()), get(OTHER))
    packets = handshake() + [first, answer, req]
    out = run(packets)
    assert "запрос №4 → HTTP 200" in out and "запрос №6 → итоговый" in out
    assert OTHER not in run(packets, NAME)
    out = run(packets, OTHER)
    assert NAME not in out and "HTTP 200" not in out and "запрос №6 → итоговый" in out


def test_incomplete_handshake_and_retransmit(run):
    syn, syn_ack, ack = handshake()
    assert "Ответ на SYN в записи не найден" in run([syn])
    assert "Завершающий ACK" in run([syn, syn_ack])
    out = run([syn, syn, syn_ack, syn, ack, tcp("RA", 501, 101, back=True)])
    assert "повтор SYN" in out and out.count("SYN №1:") == 1
    assert "затем сброс" in out and "отклонено" not in out


def test_partial_http_and_interim(run):
    first, _ = http()
    out = run(handshake() + [first, tcp("PA", 501, 101 + len(get()), b"HT", back=True)])
    assert "данных недостаточно" in out and "HTTP 200" not in out
    assert "неполная" in run(handshake() + [tcp("PA", 101, 501, b"GET / HTTP/")])
    interim = response(100)
    out = run(
        handshake()
        + [
            first,
            tcp("PA", 501, 101 + len(get()), interim, back=True),
            tcp("PA", 501 + len(interim), 101 + len(get()), response(), back=True),
        ]
    )
    assert "запрос №4 → HTTP 200 в кадре №6" in out


def test_incomplete_dns(run):
    q, a = dns_pair()
    a[DNS].an = []
    a[DNS].ancount = 1
    out = run([q, a] + handshake() + http())
    assert "не удалось разобрать DNS-ответ" in out and "только из HTTP Host" in out
    assert "HTTP 200" in out


def test_read_errors_and_empty(run, capsys, tmp_path):
    assert "Всего кадров: 0" in run([])
    for tail in (b"\x00", struct.pack("<IIII", 1, 0, 10, 10) + b"ab"):
        assert "анализ не завершён" in run(handshake(), tail=tail, code=1)
    file = tmp_path / "bad.pcap"
    for content in (b"", b"\x0a\x0d\x0d\x0a", HEADER[:6], b"not pcap"):
        file.write_bytes(content)
        assert analyzer.main([str(file)]) == 1
        assert "Ошибка" in capsys.readouterr().err
    assert analyzer.main([str(tmp_path / "absent")]) == 1
    with pytest.raises(SystemExit) as exc:
        analyzer.main([str(file), "--host", "."])
    assert exc.value.code == 2


def test_dns_partial_record(run):
    q, a = dns_pair()
    payload = bytes(a[DNS])[:-5]
    a[UDP].remove_payload()
    a[UDP].add_payload(payload)
    out = run([q, a] + handshake() + http())
    assert "не удалось разобрать DNS-ответ" in out
    assert "HTTP 200" in out
    assert "кадр №1" in out and "только из HTTP Host" in out


def test_ttl_and_numbering(run):
    packets = dns_pair() + dns_pair(OTHER) + handshake() + http()
    out = run(packets)
    assert "срок кэширования истёк" in out and "срок кэширования не истёк" in out
    assert "Host совпадает с именем из DNS-ответа №2" in out
    packets[1][DNS].an[0].ttl = 0
    assert "TTL=0 с" in run(packets, NAME)
    assert "GET" not in run(packets, "unknown.lab.test")


def test_additional_formats(tmp_path, capsys):
    for endian, tag in [(">", 0xA1B2C3D4), (">", 0xA1B23C4D), ("<", 0xA1B23C4D)]:
        path = tmp_path / "classic.dat"
        data = bytes(handshake()[0])
        path.write_bytes(
            struct.pack(endian + "IHHIIII", tag, 2, 4, 0, 0, 65535, 1)
            + struct.pack(endian + "IIII", 1, 0, len(data), len(data))
            + data
        )
        assert analyzer.main([str(path)]) == 0
        assert "SYN №1:" in capsys.readouterr().out


def test_multiple_requests(run):
    a = get()
    b = get(OTHER)
    resp = response(200)
    packets = handshake() + [
        tcp("PA", 101, 501, a),
        tcp("PA", 101 + len(a), 501, b),
        tcp("PA", 501, 101 + len(a) + len(b), resp, back=True),
        tcp("PA", 501 + len(resp), 101 + len(a) + len(b), response(500), back=True),
    ]
    text = run(packets, NAME)
    assert "запрос №4 → HTTP 200 в кадре №6" in text
    assert OTHER not in text and "HTTP 500" not in text
    text = run(packets, OTHER)
    assert "запрос №5 → HTTP 500 в кадре №7" in text
    assert NAME not in text and "HTTP 200" not in text


def test_unrelated_frames_keep_numbers(run):
    skipped = ethernet() / IP(src=CLIENT, dst=SERVER) / UDP(sport=31501, dport=8050) / b"unrelated"
    data = [skipped] + dns_pair() + handshake() + http(404)
    result = run(data, NAME)
    assert "Кадр №2: DNS-запрос" in result and "Кадр №1:" not in result
    assert "запрос №7 → HTTP 404 в кадре №8" in result


def test_fully_unmatched_host(run):
    result = run(dns_pair() + handshake() + http(), "missing.lab.test")
    assert NAME not in result
    assert "Кадр №" not in result and "Итоги TCP:" not in result
    assert "Совпадений" in result


def test_out_of_order_dns(tmp_path, capsys):
    path = tmp_path / "time.pcap"
    capture(path, dns_pair() + handshake())
    data = bytearray(path.read_bytes())
    second_record = 24 + 16 + struct.unpack_from("<I", data, 32)[0]
    struct.pack_into("<I", data, second_record, 1700000030)
    path.write_bytes(data)
    assert analyzer.main([str(path), "--host", NAME]) == 0
    assert "Итоги TCP:" not in capsys.readouterr().out
