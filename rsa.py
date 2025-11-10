# Arquivo contendo a implementação do algoritmo RSA para chaves assimétricas
import math_utils

# Função para geração das chaves pública e privada
def gen_keys():
    # Inicializa e como 65537, um primo de Fermat
    e = (2 ** 16) + 1
    # Gerar os primos, garantir que sejam diferentes e que e é um coprimo de phi
    while True:
        p = math_utils.gen_prime()
        q = math_utils.gen_prime()
        if p != q: # Se os primos são diferentes
            # Calcular n e phi(n)
            n = p * q
            phi = (p - 1) * (q - 1)
            if math_utils.gcd(e, phi) == 1: # Se e é coprimo de phi
                # Calcular d e garantir que ele é positivo
                _, d = math_utils.ext_euclid_alg(e, phi)
                d %= phi
                break

    # Temos as chaves pública e privada
    public_key = (n, e)
    private_key = (n, d)

    return public_key, private_key

# Função usada para verificação de assinaturas via chave pública
def decrypt(msg_int: int, public_key: tuple):
    n, e = public_key
    return math_utils.mod_exp(msg_int, e, n)

# Função usada para criação de assinaturas via chave privada
def encrypt(msg_int: int, private_key: tuple):
    n, d = private_key
    return math_utils.mod_exp(msg_int, d, n)

