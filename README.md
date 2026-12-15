# Morebem Imóveis

Site da Morebem Oportunidades Imobiliárias (Balneário Camboriú, SC).

- `index.html`: página única, sem build. Busca por compra, locação anual e temporada, ficha do imóvel e formulário de avaliação.
- `imoveis-publico.json`: base pública dos imóveis (sem captador, telefone de proprietário, observações internas ou número da unidade).

## Contato

Em `index.html`, procure `var CFG={whats:'',ig:'morebem_bc'}` e preencha `whats` com DDI + DDD + número, só dígitos (ex.: `5547999999999`). Sem número, os botões abrem o Instagram.

## Rodar local

```
python3 -m http.server 8000
```

Abra http://localhost:8000. O JSON é carregado por `fetch`, então não funciona abrindo o arquivo direto.
