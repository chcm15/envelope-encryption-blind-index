# ADR 0002: AES-256-GCM por campo, com o contexto como dado associado

## Contexto

Cifrar cada campo protege contra leitura, mas não contra quem tem escrita no banco: ele pode copiar o CPF cifrado de um cliente para o registro de outro, ou de um tenant para outro.

## Decisão

Cada campo é cifrado com AES-256-GCM, nonce aleatório de 96 bits e tag de 128 bits. O texto `{tenant}|{tabela}|{campo}|{id do registro}` entra como dado associado: não é guardado no texto cifrado, mas participa da autenticação. O texto cifrado leva um byte de versão e o id da DEK, para que a chave certa seja achada e o formato possa evoluir.

## Consequências

- Mover um valor cifrado para outro registro, campo ou tenant faz a decifragem falhar.
- O id do registro precisa existir antes da cifragem, por isso é gerado na aplicação (UUID v7).
- Nonce aleatório limita o volume por chave a cerca de 2^32 cifragens com segurança. A rotação da DEK resolve isso com folga.
