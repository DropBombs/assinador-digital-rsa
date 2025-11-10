# Arquivo contendo funções matemáticas necessárias para funcionamento do assinador digital

import random

# Função para cálculo de mdc (Maior Divisor Comum), usado para verificação na geração de chaves (e é coprimo de phi de n)
# Implementado com laço while para evitar o limite de recursão do Python
def gcd(m, n):
    while m > 0:
        aux = m
        m = n % m
        n = aux
    
    return n

# Função para implementação do Algoritmo de Euclides Extendido, crucial para cálculo do expoente privado d dado e
def ext_euclid_alg(m, n):
    # R é o resto, Q é o quociente, S e T são os coeficientes de Bézout
    r, next_r = m, n
    s, next_s = 1, 0
    t, next_t = 0, 1

    while next_r != 0:
        q = r // next_r
        r, next_r = next_r, r - (q * next_r)
        s, next_s = next_s, s - (q * next_s)
        t, next_t = next_t, t - (q * next_t)
    
    # Ao fim da iteração, r = mdc(m, n), s e t são os coeficientes que satisfazem m * s + n * t = r    
    # É retornado o mdc e o coeficiente de Bézout que serve como inverso modular multiplicativo (s)
    return r, s

# Função para multiplicação modular binária, que é feita em partes, mantendo o valor intermediário m * n abaixo de 2 * mod
# Para evitar que a computação seja inviável dado números gigantescos
def mod_mult(m, n, mod):
    result = 0
    # Garantir que n esteja no módulo
    n %= mod

    # Laço de processamento bit a bit
    while m > 0:
        # Se m é ímpar (bit menos significativo é 1)
        if m & 1:
            # Somar n atual ao resultado
            result = (result + n) % mod
        
        # Atualiza o valor de n
        n = (n * 2) % mod

        # Avança para o próximo bit de m com um shift à direita (divisão por 2)
        m >>= 1

    return result

# Função para cálculo de exponenciação modular (base ^ exp) % mod
def mod_exp(base, exp, mod):
    # Divisão por 0 é indefinido e por 1 é sempre 0
    if mod < 2:
        raise ValueError("O módulo (mod) deve ser maior que 1.")

    # Expoente deve ser um valor não negativo
    if exp < 0:
        raise ValueError("O expoente (exp) não pode ser um valor negativo.")

    # Inicialização
    product = 1
    base %= mod

    # Laço principal
    while exp > 0:
        if exp & 1 == 1: # Se o bit menos significante do expoente for 1, ou seja, número ímpar
            product = mod_mult(product, base, mod)

        base = mod_mult(base, base, mod) # Elevando a base ao quadrado
        exp >>= 1 # Divide o expoente em 2 via shift de bits

    return product

# Função para teste de primalidade Miller-Rabin
def is_prime(n) -> bool:
    # S é a quantidade de divisões por 2 de n - 1 até que o número seja ímpar
    d = n - 1
    s = 0
    while d % 2 == 0: # Enquanto o número for par
        d >>= 1 # Divisão por 2
        s += 1 # Contagem
    
    for k in range(40):
        a = random.randint(2, n - 2)
        x = mod_exp(a, d, n)
        if x == 1 or x == n - 1:
            continue
        
        round_passed = False
        for _ in range(s - 1):
            x = mod_exp(x, 2, n)
            if x == n - 1:
                round_passed = True
                break
        if not round_passed:
            return False
        
    return True

# Função para gerar primos a serem usados para geração de chaves
def gen_prime():
    random_number = random.getrandbits(512) # Número aleatório de 512 bits
    # Garantindo que os bits mais e menos significativos sejam 1, assim sempre temos 512 bits e um número ímpar
    random_number |= (1 << 511) | 1
    while not is_prime(random_number): # Enquanto não for primo, busque pelo próximo ímpar
        random_number += 2

    return random_number
