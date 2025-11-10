# Assinador Digital RSA & SHA-256 (Implementação Manual)

Implementação manual de um assinador digital em Python, usando **RSA de 1024 bits** para criptografia assimétrica e **SHA-256** para hashing.

Este projeto foi construído "do zero" (sem o uso de bibliotecas criptográficas externas como `cryptography`) para demonstrar um entendimento profundo dos algoritmos e dos desafios de engenharia de baixo nível.

## Como Usar

O programa é executado via linha de comando e não requer dependências externas.

```bash
# 1. Gerar um novo par de chaves (public.key, private.key)
python3 main.py generate

# 2. Criar um arquivo para assinar
echo "Este e um documento 100% autentico." > doc.txt

# 3. Assinar o arquivo (cria doc.sig)
python3 main.py sign --file doc.txt --key private.key --out doc.sig

# 4. Verificar a assinatura (a saída será "Valid signature.")
python3 main.py verify --file doc.txt --key public.key --sig doc.sig

# 5. Testar uma falha (se o documento for corrompido)
echo "adulteracao" >> doc.txt
python3 main.py verify --file doc.txt --key public.key --sig doc.sig
# Saída Esperada: Invalid signature.
```

## Arquitetura
`main.py`: O controlador (CLI com argparse) que orquestra as operações.

`rsa.py`: Lógica do RSA (geração de chaves, exponenciação).

`sha256.py`: Implementação do FIPS 180-4 (Padding, Loop de Compressão).

`math_utils.py`: Funções auxiliares (Miller-Rabin, Euclides Estendido, Exponenciação Modular).
