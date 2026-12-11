"""Запуск системных команд Windows (netsh, powershell) и корректное декодирование вывода."""
from __future__ import annotations

import subprocess
import sys

CREATE_NO_WINDOW = 0x08000000


class CommandError(RuntimeError):
    pass


def _oem_encoding() -> str:
    """Консольные утилиты Windows пишут в OEM-кодировке (для русской Windows — cp866)."""
    try:
        import ctypes

        return f"cp{ctypes.windll.kernel32.GetOEMCP()}"
    except Exception:
        return "utf-8"


def run(command: str, timeout: int = 25) -> str:
    """Выполнить команду и вернуть её вывод в виде текста."""
    if sys.platform != "win32":
        raise CommandError("Сканирование поддерживается только в Windows (используется netsh). "
                           "Для проверки работы программы используйте демо-режим.")
    try:
        proc = subprocess.run(
            command,
            capture_output=True,
            timeout=timeout,
            creationflags=CREATE_NO_WINDOW,
        )
    except FileNotFoundError as exc:
        raise CommandError(f"Команда не найдена: {command}") from exc
    except subprocess.TimeoutExpired as exc:
        raise CommandError(f"Команда выполнялась слишком долго: {command}") from exc

    return decode_output(proc.stdout + proc.stderr)


def decode_output(raw: bytes, oem: str | None = None) -> str:
    """Декодировать вывод построчно.

    netsh пишет служебный текст в OEM-кодировке (cp866 в русской Windows), а имена сетей (SSID)
    выводит «как есть» — обычно это UTF-8. Поэтому одна кодировка на весь вывод не подходит:
    строка с кириллическим SSID в UTF-8 испортилась бы при декодировании как cp866.
    """
    oem = oem or _oem_encoding()
    lines = []
    for line in raw.split(b"\n"):
        try:
            lines.append(line.decode("utf-8"))
        except UnicodeDecodeError:
            lines.append(line.decode(oem, errors="replace"))
    return "\n".join(lines)
