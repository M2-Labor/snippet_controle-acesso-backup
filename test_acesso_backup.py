"""Testes offline de RBAC e backup."""

from __future__ import annotations

from pathlib import Path

import pytest

from acesso_backup import (
    criar_backup,
    gerar_hash_senha,
    permitir,
    restaurar_backup,
    verificar_backup,
    verificar_senha,
)


def test_admin_tem_todas_as_permissoes() -> None:
    """Admin pode ler, escrever, executar e fazer backup."""
    for permissao in ("ler", "escrever", "executar", "backup"):
        assert permitir("admin", permissao) is True


def test_consulta_nao_escreve() -> None:
    """Perfil consulta só lê."""
    assert permitir("consulta", "ler") is True
    assert permitir("consulta", "escrever") is False


def test_permissao_desconhecida_nega() -> None:
    """Permissão não listada é negada para papel válido."""
    assert permitir("analista", "apagar") is False


def test_papel_invalido_levanta_erro() -> None:
    """Papel fora da matriz levanta ValueError."""
    with pytest.raises(ValueError, match="papel"):
        permitir("root", "ler")


def test_hash_e_verificacao_de_senha() -> None:
    """Senha correta confere e errada não."""
    registro = gerar_hash_senha("s3cr3t", iteracoes=1000)
    assert verificar_senha("s3cr3t", registro) is True
    assert verificar_senha("outra", registro) is False


def test_hash_usa_sal_aleatorio() -> None:
    """Mesma senha gera hashes diferentes."""
    a = gerar_hash_senha("mesma", iteracoes=1000)
    b = gerar_hash_senha("mesma", iteracoes=1000)
    assert a["sal"] != b["sal"]
    assert a["hash"] != b["hash"]


def test_senha_vazia_rejeitada() -> None:
    """Senha vazia levanta ValueError."""
    with pytest.raises(ValueError, match="senha"):
        gerar_hash_senha("")


def test_backup_e_restauracao(tmp_path: Path) -> None:
    """Backup grava, checksum confere e restaura os registros."""
    registros = [{"id": 1}, {"id": 2}]
    meta = criar_backup(tmp_path / "b.json", registros)
    assert meta["registros"] == 2
    assert verificar_backup(meta["arquivo"], meta["sha256"]) is True
    assert restaurar_backup(meta["arquivo"]) == registros


def test_backup_adulterado_falha_checksum(tmp_path: Path) -> None:
    """Alterar o arquivo invalida o checksum."""
    meta = criar_backup(tmp_path / "b.json", [{"id": 1}])
    Path(meta["arquivo"]).write_text('[{"id": 2}]', encoding="utf-8")
    assert verificar_backup(meta["arquivo"], meta["sha256"]) is False


def test_restaurar_json_invalido(tmp_path: Path) -> None:
    """Backup que não é lista levanta ValueError."""
    arquivo = tmp_path / "b.json"
    arquivo.write_text('{"id": 1}', encoding="utf-8")
    with pytest.raises(TypeError, match="lista"):
        restaurar_backup(arquivo)
