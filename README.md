# GLPI-Killer

```text
     ____ _     ____ ___   _  _____ _     _     _____ ____
    / ___| |   |  _ \_ _| | |/ /_ _| |   | |   | ____|  _ \
   | |  _| |   | |_) | |  | ' / | || |   | |   |  _| | |_) |
   | |_| | |___|  __/| |  | . \ | || |___| |___| |___|  _ <
    \____|_____|_|  |___| |_|\_\___|_____|_____|_____|_| \_\

                GLPI offensive recon. Version lock. CVE arsenal.
```

**GLPI-Killer** e uma console ofensiva de reconhecimento para GLPI feita para
separar chute de evidencia. Ela mapeia a superficie exposta, tenta travar a
versao real do GLPI por multiplos fingerprints, correlaciona CVEs oficiais por
release e executa blades ativos seguros para apontar onde o alvo esta sangrando.

Nao e um scanner preguicoso que grita vulneravel so porque recebeu HTTP 200.
O GLPI-Killer classifica cada achado por confiabilidade, mostra a base tecnica
do julgamento e deixa claro o que foi confirmado, o que e risco por versao e o
que e apenas superficie acessivel.

> Use somente em ambientes seus ou em testes explicitamente autorizados.

## O Que Ele Faz

- **Recon agressivo por padrao**: passou `-u`, ele roda o arsenal completo.
- **Version trace inteligente**: procura versao em telemetry, status, assets,
  source maps, metadados expostos, changelog e hashes de releases oficiais.
- **CVE arsenal atualizado**: cruza a versao detectada com CVEs historicas,
  CVEs novas de releases oficiais e janelas de risco por branch.
- **Active CVE blades**: valida superficies com requisicoes GET nao destrutivas.
- **Anti falso positivo**: nao confia so em status code; detecta redirect de
  login, pagina generica, `403`, HTML fake e resposta que nao bate com o tipo
  esperado.
- **Exposure hunt**: procura arquivos sensiveis, logs, metadata, storage,
  diretorios e ferramentas de servidor.
- **Plugin hunt**: tenta identificar plugins reais sem aceitar redirect/login
  como prova.
- **Credential matrix**: testa credenciais padrao ou wordlist `user:password`.
- **Kill report final**: saida organizada com cores, totais, evidencia, risco,
  janelas de CVE e grau de confiabilidade.

## Niveis De Confianca

O relatorio final usa labels para evitar leitura errada:

```text
[CONFIRMED]     Evidencia direta: arquivo exposto, plugin real, credencial valida ou indicador forte.
[VERSION-RISK]  CVE bate pela versao travada. Nao significa exploit ativo, mas a janela vulneravel fecha.
[INDICATOR]     Indicador medio por superficie segura ou endpoint com marcador relevante.
[SURFACE]       Superficie de baixa confianca. Rota existe, mas pode estar protegida por auth/403.
[MISS]          Testado e nao exposto pelo metodo seguro atual.
```

Regra pratica: **CONFIRMED e VERSION-RISK importam primeiro**. SURFACE e pista
para investigar, nao prova de comprometimento.

## Ordem De Ataque

O modo padrao roda nessa ordem:

1. **Target recon**: valida o alvo, normaliza URL e coleta headers.
2. **Version trace**: tenta travar a versao por evidencias diretas e hashes.
3. **Exposure hunt**: arquivos, logs, storage, status, telemetry e server paths.
4. **Plugin hunt**: identificacao de plugins e tentativa de extrair versao.
5. **CVE arsenal**: correlacao por versao e blades ativos seguros.
6. **Credential matrix**: tentativas de login ficam por ultimo.

Essa ordem e intencional: primeiro o programa entende o alvo, depois mede a
superficie, depois cruza CVE, e so no final toca em login.

## Instalacao

```bash
git clone <seu-repositorio>/GLPI-Killer.git
cd GLPI-Killer
python3 -m venv .venv
. .venv/bin/activate
pip install -r requirements.txt
```

O binario principal tambem tenta reexecutar automaticamente usando `.venv`
quando ela existe.

## Uso Rapido

Modo agressivo completo:

```bash
./GLPI-Killer.py -u https://glpi.alvo.local
```

So CVE arsenal:

```bash
./GLPI-Killer.py -u https://glpi.alvo.local -e
```

Forcar uma versao quando voce ja sabe a versao real:

```bash
./GLPI-Killer.py -u https://glpi.alvo.local -e --version 10.0.18
```

Credential matrix com arquivo:

```bash
./GLPI-Killer.py -u https://glpi.alvo.local -C creds.txt
```

Formato do arquivo:

```text
admin:admin
glpi:glpi
tecnico:SenhaForte123
```

## Help

```text
usage: GLPI-Killer.py [-h] -u url [-e] [-c] [-C credsfile] [-f] [-p] [-d]
                      [--version version] [--offline-cves]

GLPI-Killer - GLPI offensive recon. Default mode is aggressive.

optional arguments:
  -h, --help         show this help message and exit
  -u url             Target GLPI URL
  -e                 Run only the CVE arsenal after recon
  -c                 Run only the built-in credential matrix after recon
  -C credsfile       Run credential matrix using a user:password file
  -f                 Run only exposure hunt after recon
  -p                 Run only plugin hunt after recon
  -d                 Enable debug output
  --version version  Force GLPI version when automatic detection fails
  --offline-cves     Disable GitHub release CVE refresh and online asset fingerprinting
```

## O Que Ele Procura

**Versao e fingerprint**

- GLPI exposto no HTML.
- `ajax/telemetry.php`.
- `status.php`.
- `public/lib/*.js.map`.
- `build/manifest.json` e `entrypoints.json`.
- `composer.lock`, `package.json`, `vendor/composer/installed.json`.
- Hashes de assets comparados contra tags oficiais do GLPI.

**Exposicao**

- Logs em `files/_log`.
- `CHANGELOG.md`.
- metadata de build e dependencias.
- storage em `files`, `_uploads`, `_dumps`, `_inventories`.
- `phpmyadmin`, `adminer`, `ocsreport`.
- endpoints de documentos, inventario, API, planejamento, search e knowledge base.

**CVE**

- CVEs antigas da base local.
- CVEs novas extraidas de releases oficiais do GLPI.
- Janelas por branch (`10.0.x`, `11.0.x`).
- Active blades seguros para superficies relacionadas a SQLi, XSS, SSRF,
  documentos, inventario, API, forms, webhooks, templates e auth.

## Filosofia

GLPI-Killer nao tenta parecer bonito escondendo incerteza. Ele mostra:

- **o que foi testado**;
- **o que respondeu**;
- **por que uma versao foi travada ou chutada**;
- **qual CVE entra na janela daquela versao**;
- **qual achado e prova e qual achado e so superficie**.

Se o alvo esta velho, mal configurado ou expondo arquivo que nao deveria, o
relatorio final deixa isso claro. Se nao existe prova suficiente, ele tambem
diz isso sem inventar vulnerabilidade.

## Configuracao

Proxy:

```python
PROXY = {
    "http": "http://127.0.0.1:8080",
    "https": "http://127.0.0.1:8080",
}
```

Headers customizados:

```python
HEADERS = {
    "X-FORWARDED-FOR": "127.0.0.1",
}
```

Versao forcada:

```python
VERSION = "10.0.18"
```

## Aviso

GLPI-Killer e uma ferramenta de auditoria ofensiva. Use com autorizacao,
registre seus testes e trate qualquer achado como dado sensivel.
