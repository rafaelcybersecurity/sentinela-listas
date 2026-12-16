# Listas de proteção do Sentinela

Listas públicas que o app **Sentinela** (segurança para Android) baixa para bloquear sites de golpe e
reconhecer vírus de Android. São montadas automaticamente a cada 6 horas e publicadas no GitHub Pages.

| Arquivo | O que tem |
|---|---|
| `golpes.txt` | Um domínio por linha: sites que espalham vírus ou golpes |
| `assinaturas.txt` | `sha256 nome`: impressões digitais de vírus de Android conhecidos |
| `manifesto.txt` | Versão e SHA-256 de cada arquivo (o app recusa arquivo que não bate) |

## Fontes

- [URLhaus](https://urlhaus.abuse.ch/) e [MalwareBazaar](https://bazaar.abuse.ch/), da abuse.ch
  (dados sob CC0). A chave de acesso fica só no segredo `ABUSECH_AUTH_KEY` deste repositório.
- Golpes brasileiros cadastrados à mão em `ferramentas/manuais/`.

Sites de uso geral (GitHub, Google Drive, Discord etc.) e endereços IP ficam de fora, para não quebrar o
celular de ninguém.

## Rodar no computador

```
node --test ferramentas/*.test.mjs
ABUSECH_AUTH_KEY=<sua chave> node ferramentas/montar-listas.mjs publicar
```

Achou um site bloqueado por engano? Abra uma issue.
