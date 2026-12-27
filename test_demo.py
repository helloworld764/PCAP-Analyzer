from pathlib import Path

import analyzer


def test_two_attempts(capsys):
    capture = Path(__file__).parent / "captures" / "two-attempts.pcap"

    code = analyzer.main([str(capture), "--host", "panel.lab.test"])
    output = capsys.readouterr().out

    assert code == 0
    assert "Всего кадров: 18" in output

    first, second = output.split("Итоги TCP:")[1].split("SYN №7:")

    assert "SYN №3:" in first
    assert "RST в кадре №4" in first
    assert "HTTP 200" not in first

    assert "ACK в кадре №9" in second
    assert "запрос №10 → HTTP 200 в кадре №12" in second