# Arquivo principal para controle das operações do assinador digital
import rsa, sha256, argparse

# Função para geração de chaves pública e privada
def generate_keys(pub_key_file="public.key", priv_key_file="private.key"):
    # Chamada da função de geração de chaves
    public_key, private_key = rsa.gen_keys()
    n, e = public_key
    d = private_key[1]
    # Escrita das chaves nos arquivos
    with open(pub_key_file, 'w') as f:
        f.write(f"{n}, {e}")
        print("Public key written to", pub_key_file)

    with open(priv_key_file, 'w') as f:
        f.write(f"{n}, {d}")
        print("Private key written to", priv_key_file)

# Função para assinatura digital do hash utilizando a chave privada 
def sign(file_to_sign, private_key_file="private.key", output_file="doc.sig"):
    # Leitura do arquivo com a chave privada
    with open(private_key_file, 'r') as f:
        n_str, d_str = f.read().split(',')
        private_key = (int(n_str), int(d_str))
    
    # Leitura do arquivo a ser assinado como bytes
    with open(file_to_sign, 'rb') as f:
        msg_bytes = f.read()
    
    # Aplicação da função hash e transformação para int
    hash_bytes = sha256.hash(msg_bytes)
    hash_int = int.from_bytes(hash_bytes, 'big')
    # Assinatura do hash gerado (criptografa a mensagem com a chave privada)
    signature = rsa.encrypt(hash_int, private_key)
    # Escrita da assinatura como bytes
    n = private_key[0]
    sig_bytes = signature.to_bytes((n.bit_length() + 7) // 8, 'big')
    with open(output_file, 'wb') as f:
        f.write(sig_bytes)
        print("Signed file written to", sig_bytes)


# Função para verificação da validade da assinatura fornecida
def verify(file_to_verify, public_key_file, signed_file):
    # Leitura do arquivo com a chave pública    
    with open(public_key_file, 'r') as f:
        n_str, e_str = f.read().split(',')
        public_key = (int(n_str), int(e_str))

    # Leitura do arquivo assinado e convertido para int    
    with open(signed_file, 'rb') as f:
        sig_bytes = f.read()
        sig_int = int.from_bytes(sig_bytes, 'big')
    
    # Obtenção do hash do arquivo assinado (descriptografa a mensagem com a chave pública)
    signature_hash = rsa.decrypt(sig_int, public_key)
    
    # Leitura do arquivo original a ser verificado
    with open(file_to_verify, 'rb') as f:
        msg_bytes = f.read()
    
    # Aplicação da função hash ao arquivo original
    original_hash_bytes = sha256.hash(msg_bytes)
    original_hash = int.from_bytes(original_hash_bytes, 'big')

    # Comparação dos hashes
    if original_hash == signature_hash:
        print("Valid signature.")
    else:
        print("Invalid signature.")


# Inicialização do parser e subparser
parser = argparse.ArgumentParser(description="A simple digital signature tool using RSA assymetric cryptography and SHA-256 as hashing algorithm.")
subparser = parser.add_subparsers(dest='command', required=True)

# Comando para geração de chaves
gen_parser = subparser.add_parser("generate", help="Generate a new public/private key pair.")
gen_parser.add_argument("--pubkey", default="public.key", help="Public key output file.")
gen_parser.add_argument("--privkey", default="private.key", help="Private key output file.")

# Comando para assinatura de arquivos
sign_parser = subparser.add_parser("sign", help="Sign a file digitally using a private key.")
sign_parser.add_argument("--file", required=True, help="The file to sign.")
sign_parser.add_argument("--key", default="private.key", help="Private key file to use (default: private.key)")
sign_parser.add_argument("--out", default="doc.sig", help="Output of digitally signed file (default: doc.sig)")

# Comando para verificação de assinatura
verify_parser = subparser.add_parser("verify", help="Verify the integrity of a message with a public key and digital signature.")
verify_parser.add_argument("--file", required=True, help="The original file to verify.")
verify_parser.add_argument("--key", default="public.key", help="Public key file to use (default: public.key)")
verify_parser.add_argument("--sig", required=True, help="The digitally signed file to verify against.")

# Parse dos argumentos
args = parser.parse_args()

# Lógica de execução dos comandos
if args.command == 'generate':
    generate_keys(args.pubkey, args.privkey)
elif args.command == 'sign':
    sign(args.file, args.key, args.out)
elif args.command == 'verify':
    verify(args.file, args.key, args.sig)
