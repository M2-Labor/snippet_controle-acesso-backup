"""Controle de acesso (RBAC) e backup verificável por checksum.

Cobre "controle de acessos, permissões e backups": autorização por papel,
hash de senha com PBKDF2-HMAC-SHA256 (sal por senha), backup JSON com
checksum SHA-256 e verificação de integridade na restauração. Stdlib only.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import secrets
from collections.abc import Iterable
from pathlib import Path
from typing import Any

PAPEIS: dict[str, set[str]] = {
    "admin": {"ler", "escrever", "executar", "backup"},
    "analista": {"ler", "escrever"},
    "consulta": {"ler"},
}
_ITERACOES = 100_000


def permitir(papel: str, permissao: str) -> bool:
    """Verifica se o papel tem a permissão.

    Args:
        papel: Um de ``PAPEIS``.
        permissao: Ação solicitada.

    Returns:
        ``True`` se permitido; ``False`` caso contrário.

    Raises:
        ValueError: Se o papel não existir.
    """
    if papel not in PAPEIS:
        raise ValueError(f"papel inválido: {papel!r}")
    return permissao in PAPEIS[papel]


def gerar_hash_senha(senha: str, iteracoes: int = _ITERACOES) -> dict[str, Any]:
    """Gera hash de senha com sal aleatório.

    Args:
        senha: Senha em texto puro.
        iteracoes: Custo do PBKDF2.

    Returns:
        Dicionário com ``sal``, ``hash`` e ``iteracoes``.

    Raises:
        ValueError: Se a senha estiver vazia.
    """
    if not senha:
        raise ValueError("senha não pode ser vazia")
    sal = secrets.token_bytes(16)
    digest = hashlib.pbkdf2_hmac("sha256", senha.encode("utf-8"), sal, iteracoes)
    return {"sal": sal.hex(), "hash": digest.hex(), "iteracoes": iteracoes}


def verificar_senha(senha: str, registro: dict[str, Any]) -> bool:
    """Compara senha com o hash registrado em tempo constante.

    Args:
        senha: Senha candidata.
        registro: Saída de :func:`gerar_hash_senha`.

    Returns:
        ``True`` se conferir; ``False`` caso contrário.
    """
    sal = bytes.fromhex(str(registro["sal"]))
    esperado = bytes.fromhex(str(registro["hash"]))
    calculado = hashlib.pbkdf2_hmac(
        "sha256", senha.encode("utf-8"), sal, int(registro["iteracoes"])
    )
    return hmac.compare_digest(esperado, calculado)


def criar_backup(destino: str | Path, registros: Iterable[dict[str, Any]]) -> dict[str, Any]:
    """Grava registros em JSON e devolve checksum SHA-256.

    Args:
        destino: Caminho do arquivo de backup.
        registros: Registros serializáveis em JSON.

    Returns:
        Dicionário com ``arquivo``, ``sha256`` e ``registros``.
    """
    caminho = Path(destino)
    caminho.parent.mkdir(parents=True, exist_ok=True)
    dados = list(registros)
    conteudo = json.dumps(dados, ensure_ascii=False, sort_keys=True).encode("utf-8")
    caminho.write_bytes(conteudo)
    return {
        "arquivo": str(caminho),
        "sha256": hashlib.sha256(conteudo).hexdigest(),
        "registros": len(dados),
    }


def verificar_backup(caminho: str | Path, sha256_esperado: str) -> bool:
    """Confere se o arquivo de backup mantém o checksum original."""
    conteudo = Path(caminho).read_bytes()
    return hmac.compare_digest(hashlib.sha256(conteudo).hexdigest(), sha256_esperado)


def restaurar_backup(caminho: str | Path) -> list[dict[str, Any]]:
    """Lê o backup de volta para lista de registros."""
    dados = json.loads(Path(caminho).read_text(encoding="utf-8"))
    if not isinstance(dados, list):
        raise TypeError("backup inválido: esperado uma lista")
    return dados
