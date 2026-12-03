# Escanor

CLI em Rust que encadeia ferramentas de recon para programas de bug bounty:

`subfinder → httpx-toolkit → subzy → katana → nuclei`

O Escanor não substitui validação manual e não garante encontrar todas as vulnerabilidades. Use apenas ativos autorizados e siga o escopo e as regras do programa.

## Requisitos

- Rust e Cargo
- `subfinder`
- ProjectDiscovery `httpx` (o executável padrão usado pelo Escanor é `httpx-toolkit`)
- `subzy`
- `katana`
- `nuclei`

## Instalação

```bash
cargo install --git https://github.com/wilkhp29/escanor
```

## Uso rápido

```bash
escanor -u example.com
```

Na primeira execução, o Escanor cria `recon-output/example.com.scope.txt` com somente `example.com`. Revise o escopo do programa e edite esse arquivo antes de incluir outros ativos. Ele aceita hosts exatos e curingas por label, por exemplo:

```text
example.com
api.example.com
prod-*.example.com
*.staging.example.com
!community.example.com
```

Prefixe uma entrada com `!` para excluí-la do escopo, inclusive durante o crawling e o DAST. As entradas precisam pertencer ao domínio informado com `-u`. O arquivo de escopo é ignorado pelo Git. Para usar outro arquivo:

```bash
escanor -u example.com --scope-file /caminho/para/escopo.txt
```

## O que executa

1. `subfinder` enumera subdomínios passivamente.
2. O arquivo de escopo filtra os hosts antes de qualquer etapa ativa.
3. `httpx-toolkit` identifica serviços HTTP ativos, respeitando a taxa configurada.
4. `subzy` verifica possíveis subdomain takeovers nos hosts filtrados.
5. `katana` coleta URLs e endpoints encontrados durante o crawling, dentro do escopo.
6. `nuclei` atualiza os templates, executa uma varredura geral com DAST de baixa agressividade e aplica tags de templates compatíveis com as tecnologias detectadas por host. Testes de DoS e intrusivos são excluídos.

O Nuclei usa limite padrão de 5 requisições por segundo. Para pular a atualização dos templates numa execução:

```bash
escanor -u example.com --skip-template-update
```

## Resultados

O diretório `recon-output/` contém as saídas das etapas. Os achados atuais do Nuclei ficam em `nuclei.jsonl`; `new-findings.jsonl` lista achados novos em relação ao histórico `nuclei-history.jsonl`.

## Desenvolvimento

```bash
cargo check
cargo build --release
```

