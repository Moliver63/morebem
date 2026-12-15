# Morebem Imóveis

Site e painel administrativo da Morebem Oportunidades Imobiliárias (Balneário Camboriú, SC).

## Estrutura

- `index.html`: site público (busca de imóveis, ficha, formulário de contato). Funciona sozinho, como página estática.
- `server.js`: servidor Node 18+ sem dependências obrigatórias. Entrega o site, a API e o painel.
- `admin/index.html`: painel administrativo (`/admin/`).
- `imoveis-publico.json`: base pública usada quando o servidor ainda não tem imóveis cadastrados.

## O que o painel faz

- **Painel**: indicadores clicáveis, leads por dia (7, 30, 90 dias ou ano), imóveis por bairro, funil, atividade recente.
- **Imóveis**: busca, filtros, ordenação, edição completa, mostrar ou ocultar no site, importar JSON da carteira, exportar CSV.
- **Leads**: funil em colunas (arrastar entre etapas). Leads do formulário do site entram em "Novo".
- **Qualidade dos dados**: imóveis sem valor, valor suspeito, sem bairro, possíveis duplicados.
- **Auditoria**: quem fez o quê e quando.
- **Equipe**: papéis `superadmin`, `admin` e `corretor`, com convite por link.
- **Configurações**: WhatsApp, Instagram e CRECI do site, e troca de senha.

Quando o site roda pelo servidor, o JSON público é gerado do que está cadastrado no painel (sem captador, telefone, observações nem número da unidade) e os botões de contato usam o WhatsApp das configurações.

## Segurança

- Senhas com scrypt. Sessão em cookie assinado (HMAC), `HttpOnly`, `SameSite=Strict`, 7 dias.
- Limite de tentativas de login e de envio de leads por IP.
- Toda escrita exige `application/json` e sessão válida. Cada papel só acessa o que lhe cabe.
- Dados fora do Git: `data/` está no `.gitignore`. Nunca suba a carteira interna (com telefones) para o repositório.

## Rodar local

```
ADMIN_EMAIL=voce@exemplo.com ADMIN_PASSWORD='uma-senha-forte' node server.js
```

Abra http://localhost:3000 (site) e http://localhost:3000/admin/ (painel). Sem `ADMIN_PASSWORD`, o servidor gera uma senha provisória e mostra no log na primeira vez.

## Variáveis de ambiente

| Variável | Para que serve |
| --- | --- |
| `ADMIN_EMAIL`, `ADMIN_PASSWORD` | Superadmin criado na primeira execução |
| `DATABASE_URL` | Postgres (recomendado em produção). Sem ela, usa arquivo em `DATA_DIR` |
| `DATA_DIR` | Pasta do arquivo de dados (padrão `./data`). Em hospedagem, precisa ser disco persistente |
| `PORT` | Porta (padrão 3000) |

## Publicar no Render

Serviço web Node: build `npm install`, start `npm start`, com `ADMIN_EMAIL`, `ADMIN_PASSWORD` e `DATABASE_URL` (Postgres do Render). Depois de entrar no painel, use **Imóveis > Importar JSON** para carregar a carteira.

## Contato sem servidor

Se o site rodar só como página estática, edite em `index.html` a linha `var CFG={whats:'',ig:'morebem_bc'}` e preencha `whats` (DDI + DDD + número, só dígitos).
