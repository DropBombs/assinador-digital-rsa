# Arquivo contendo a implementação de um algoritmo de hashing seguindo o padrão NIST para SHA256
# Definição das palavras constantes em hexadecimal
K = [0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01,
    0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 
    0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 
    0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116, 0x1e376c08, 
    0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
    0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2]

# Definição dos valores iniciais do hash em hexadecimal
H0 = 0x6a09e667
H1 = 0xbb67ae85
H2 = 0x3c6ef372
H3 = 0xa54ff53a
H4 = 0x510e527f
H5 = 0x9b05688c
H6 = 0x1f83d9ab
H7 = 0x5be0cd19

# Função rotação para a direita, considerando palavras de 32 bits
def rotr(n, x):
    return ((x >> n) | (x << (32 - n))) & 0xFFFFFFFF # & 0xFFFFFFFF é usado para garantir que os valores permaneçam com 32 bits (bit masking)

# Função de escolha
def ch(x, y, z):
    return (x & y) ^ (~x & z)

# Função de maioria
def maj(x, y, z):
    return (x & y) ^ (x & z) ^ (y & z)

# Funções sigma maiúsculo e minúsculo
def Sigma0(x):
    return rotr(2, x) ^ rotr(13, x) ^ rotr(22, x)

def Sigma1(x):
    return rotr(6, x) ^ rotr(11, x) ^ rotr(25, x)

def sigma0(x):
    return rotr(7, x) ^ rotr(18, x) ^ (x >> 3)

def sigma1(x):
    return rotr(17, x) ^ rotr(19, x) ^ (x >> 10)

# Função de padding, tratando tudo em bytes
def padding(msg: bytes) -> bytes:
    # Tamanho original da mensagem em bytes
    length = len(msg) * 8
    msg += b'\x80' # Adiciona o bit 10000000 à mensagem
    zeros = (56 - len(msg)) % 64 # Calcula quantos zeros são necessários para o padding
    msg += b'\x00' * zeros # Adiciona-os
    msg += length.to_bytes(8, 'big') # Adiciona o tamanho original da mensagem convertido em bytes ao final
    
    return msg


# Função de hash principal 
def hash(msg: bytes) -> bytes:
    # Valor de hash inicial com as 8 palavras de 32 bits
    H = [H0, H1, H2, H3, H4, H5, H6, H7]
    if isinstance(msg, str): # Se a mensagem for uma string, fazer enconding em UTF-8
        msg = msg.encode('utf-8')
    padded_msg = padding(msg) # Padding da mensagem
    num_blocks = len(padded_msg) // 64 # Calcular o número de blocos de 64 bytes
    
    # Laço principal para iteração de cada bloco
    for i in range(num_blocks):
        chunk = padded_msg[i * 64 : (i + 1) * 64] # Fatiamento do bloco atual
        W = [0] * 64 # Message schedule com 64 inteiros

        # Laços para preenchimento das palavras (W) do message schedule
        # 16 primeiros blocos da mensagem
        for t in range(16):
            W[t] = int.from_bytes(chunk[t * 4 : (t + 1) * 4], 'big')

        # Aplicação das funções sigma 
        for t in range(16, 64):
            W[t] = (sigma1(W[t - 2]) + W[t - 7] + sigma0(W[t - 15]) + W[t - 16]) & 0xFFFFFFFF
        
        # Inicialização das variáveis com os hash values
        a, b, c, d, e, f, g, h = H[0], H[1], H[2], H[3], H[4], H[5], H[6], H[7]

        # Definição de duas palavras temporárias T1 e T2 e aplicação das respectivas funções
        for t in range(64):
            T1 = (h + Sigma1(e) + ch(e, f, g) + K[t] + W[t]) & 0xFFFFFFFF
            T2 = (Sigma0(a) + maj(a, b, c)) & 0xFFFFFFFF
            h = g
            g = f
            f = e
            e = (d + T1) & 0xFFFFFFFF
            d = c
            c = b
            b = a
            a = (T1 + T2) & 0xFFFFFFFF
        
        # Computação dos hash values intermediários
        H[0] = (H[0] + a) & 0xFFFFFFFF
        H[1] = (H[1] + b) & 0xFFFFFFFF
        H[2] = (H[2] + c) & 0xFFFFFFFF
        H[3] = (H[3] + d) & 0xFFFFFFFF
        H[4] = (H[4] + e) & 0xFFFFFFFF
        H[5] = (H[5] + f) & 0xFFFFFFFF
        H[6] = (H[6] + g) & 0xFFFFFFFF
        H[7] = (H[7] + h) & 0xFFFFFFFF

    # Transformando os valores de inteiros para bytes
    for i in range(8):
        H[i] = H[i].to_bytes(4, 'big')
    
    # Concatenar o resultado final
    digest = b''.join(H)
    return digest
