# ADR 0003: índice cego com HMAC para busca exata

## Contexto

Com CPF e e-mail cifrados com nonce aleatório, o mesmo valor gera textos diferentes e o banco não consegue buscar. Guardar um SHA-256 do CPF não protege nada: existem só cerca de um bilhão de CPFs, e testar todos leva minutos.

## Decisão

Ao lado do valor cifrado, guardamos `HMAC-SHA256(chave do índice, valor normalizado)`. A chave do índice é própria do tenant e do campo, derivada separada da KEK. A normalização (só dígitos no CPF, minúsculas no e-mail) acontece antes, senão a busca exata falha. A busca vai por POST para o valor não aparecer em URL.

## Consequências

- Busca exata por CPF e e-mail usa índice comum do banco, sem decifrar a tabela.
- Quem tem o banco vê quais registros têm o mesmo CPF dentro de um tenant. É o preço da busca e foi aceito.
- Não há busca parcial nem por prefixo.
- Trocar a chave do índice exige recalcular todos os índices do tenant. Por isso ela não gira junto com a KEK.
- No apagamento criptográfico os índices também são apagados, para que não sirvam de confirmação de um CPF conhecido.
