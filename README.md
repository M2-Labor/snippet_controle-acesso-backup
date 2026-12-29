# controle-acesso-backup

![Banner](assets/banner.svg)

[![CI](https://github.com/M2-Labor/snippet_controle-acesso-backup/actions/workflows/ci.yml/badge.svg)](https://github.com/M2-Labor/snippet_controle-acesso-backup/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-green.svg)](LICENSE) ![Python](https://img.shields.io/badge/Python-3.12-3776AB?logo=python&logoColor=white) ![Tests](https://img.shields.io/badge/tests-10%20passed-brightgreen)

Controle de acesso (**RBAC**) e **backup verificável**: autorização por papel,
hash de senha com PBKDF2-HMAC-SHA256 e checksum SHA-256 na restauração.
Cobre "controle de acessos, permissões e backups". Stdlib only.

## Em 30 segundos

- **Problema:** permissões espalhadas no código e backup sem verificação de integridade.
- **Decisão:** matriz de papéis explícita, senha com sal + PBKDF2 (comparação em tempo constante) e backup JSON com SHA-256.
- **Prova:** demo + 10 testes offline (RBAC, hash, backup, adulteração detectada).
- **Limitação:** RBAC em memória; não integra SSO/LDAP nem criptografa o arquivo de backup em repouso.

## Como rodar

```bash
python run.py
```

Testes:

```bash
python -m pytest -q --cov=acesso_backup --cov-report=term
```

## O que prova

- Matriz de permissões por papel (`admin`, `analista`, `consulta`)
- Hash de senha com sal aleatório e verificação em tempo constante
- Backup com checksum SHA-256 e detecção de adulteração
- 10 testes offline

## Output real

```text
$ python run.py
admin pode backup: True
consulta pode escrever: False
senha confere: True
senha errada: False
backup: 2 registros | sha256: ebbba0e3c8e1
checksum ok: True
restaurado: [{'id': 1}, {'id': 2}]
```

## Limitação

Não cobre criptografia em repouso, rotação de chaves nem login/sessão.
Próximo passo: integrar com provedor de identidade e audit log (ver `lgpd-governanca`).
