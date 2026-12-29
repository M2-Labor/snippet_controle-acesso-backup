"""Demo offline de RBAC e backup verificável.

Uso::

    python run.py
"""

from __future__ import annotations

import tempfile
from pathlib import Path

from acesso_backup import (
    criar_backup,
    gerar_hash_senha,
    permitir,
    restaurar_backup,
    verificar_backup,
    verificar_senha,
)


def main() -> int:
    """Executa a demo e imprime os resultados.

    Returns:
        ``0`` em sucesso.
    """
    print("admin pode backup:", permitir("admin", "backup"))
    print("consulta pode escrever:", permitir("consulta", "escrever"))

    registro = gerar_hash_senha("senha-forte")
    print("senha confere:", verificar_senha("senha-forte", registro))
    print("senha errada:", verificar_senha("errada", registro))

    with tempfile.TemporaryDirectory() as tmp:
        meta = criar_backup(Path(tmp) / "backup.json", [{"id": 1}, {"id": 2}])
        print("backup:", meta["registros"], "registros | sha256:", meta["sha256"][:12])
        print("checksum ok:", verificar_backup(meta["arquivo"], meta["sha256"]))
        print("restaurado:", restaurar_backup(meta["arquivo"]))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
