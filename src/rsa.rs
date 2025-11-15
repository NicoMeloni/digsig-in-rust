#![allow(warnings)]

use crate::sha;
use rand::Rng;


pub fn generate_rsa_primes() -> (u32, u32) {
    let p = find_prime();

    // Procura um candidato q diferente de p.
    let q = loop {
        let q_candidate = find_prime();
        if q_candidate != p {
            break q_candidate;
        }
    };
    
    (p, q)
}

/// Encontra um provável primo de 32 bits.
fn find_prime() -> u32 {
    let mut rng = rand::rng();
    
    let start_range = 1u32 << 31; // 2^31, garantindo que o ultimo bit esteja setado para que tenha de fato 32 bits
    let end_range = u32::MAX;

    loop {
        let mut candidate: u32 = rng.random_range(start_range..=end_range);
        
        candidate = candidate | 1; // Ativa o ultimo bit (impar, claro).

    
        // Testando até 2000 candidatos ímpares a partir daqui antes de tentar um novo ponto de partida aleatório.
        for _ in 0..2000 {
            // Testando a primalidade com 40 rodadas de Miller-Rabin.
            if is_prime(candidate, 40) {
                return candidate;
            }

            // Se não for primo, tenta o próximo ímpar.
            // Usa checked_add para lidar com overflow/underflow (retorna some ou none).
            match candidate.checked_add(2) {
                Some(next_odd) => {
                    // Garante que ainda estamos dentro do range definido.
                    if next_odd >= start_range {
                        candidate = next_odd;
                    } else {
                        candidate = start_range | 1;
                    }
                },
                None => {
                    // Overflow, reseta para o início do range.
                    candidate = start_range | 1;
                }
            }
        }
        // Se não achou em 2000 tentativas, o loop reinicia com um novo candidato aleatório.
    }
}

/// Implementação do Teste de Primalidade de Miller-Rabin, n é o número a ser testado e k é o número de rodadas.
fn is_prime(n: u32, k: u32) -> bool {
    // Alguns casos base.
    if n <= 1 || n == 4 { return false; }
    if n <= 3 { return true; } // 2 e 3 são primos
    if n % 2 == 0 { return false; } //numeros pares

    // Fatoração: Escreve n-1 como d * 2^s
    let mut d = n - 1;
    let mut s = 0;
    // Enquanto for possível dividir d por 2, incrementa s: n - 1 = d * 2^s
    while d % 2 == 0 {
        d /= 2;
        s += 1; 
    }

    let mut rng = rand::rng();

    // Executa k rodadas do teste.
    'witness_loop: for _ in 0..k {
        // Escolhe uma "testemunha" aleatória 'a' no intervalo [2, n-2]
        let a = rng.random_range(2..n - 1);

        // Calcula x = a^d % n
        let mut x = mod_pow(a as u64, d as u64, n as u64) as u32;

        if x == 1 || x == n - 1 {
            continue 'witness_loop; // Provável primo, próxima rodada.
        }

        // Repete s-1 vezes
        for _ in 0..(s - 1) {
            // x = x^2 % n
            // Usando u64 para o cálculo intermediário x*x para evitar overflow de u32.
            let x_u64 = x as u64;
            x = ((x_u64 * x_u64) % (n as u64)) as u32;

            if x == n - 1 {
                continue 'witness_loop; // Provável primo, próxima rodada.
            }
        }

        // Se chegamos aqui, a é uma testemunha de que n é composto: não primo.
        return false;
    }

    // Se n passou em todas as k rodadas, é provavelmente primo.
    true
}

/// Calcula (base^exponent) % modulus
fn mod_pow(base: u64, exponent: u64, modulus: u64) -> u64 {
    if modulus == 0 { panic!("Módulo não pode ser zero"); }
    if modulus == 1 { return 0; }

    // Usamos u64 para todos os cálculos intermediários para evitar overflow, já que (u32 * u32) cabe em um u64.
    let mut res: u128 = 1;
    let mut base = base as u128 % modulus as u128;
    let mut exp = exponent;
    let modulus = modulus as u128;

    if base == 0 { return 0; }

    while exp > 0 {
        // Se o bit menos significativo de exp é 1 (exp é ímpar).
        if exp % 2 == 1 {
            res = (res * base) % modulus;
        }
        
        // exp = exp / 2
        exp >>= 1;
        
        // base = base^2 % modulus
        base = (base * base) % modulus;
    }
    
    res as u64
}

// Assinar
fn rsa_encrypt(m: u64, key: u64, n: u64) -> u64 {
    mod_pow(m as u64, key as u64, n as u64)
}

// Verificar
fn rsa_decrypt(c: u64, key: u64, n: u64) -> u64 {
    mod_pow(c as u64, key as u64, n as u64)
}

pub fn gcd(mut a: u64, mut b: u64) -> u64{
    while b != 0 {
        let temp = b;
        b = a % b;
        a = temp;
    }   
    a 
}

// Calcula o inverso modular de a mod b (a^-1 mod b).
// Usa o Algoritmo de Euclides Estendido com tipos i128 para evitar overflow com módulos de 64 bits.
// Vídeo referencia https://www.youtube.com/watch?v=oRwuQrm3gqE
pub fn inverso_modular(a: i128, b: i128) -> Option<i128> {
    // Garante que 'a' esteja no intervalo [0, b-1] (no caso, seja positivo).
    let a = (a % b + b) % b;

    let (mut t, mut new_t) = (0, 1);
    let (mut r, mut new_r) = (b, a);

    while new_r != 0 {
        let q = r / new_r;
        (t, new_t) = (new_t, t - q * new_t);
        (r, new_r) = (new_r, r - q * new_r);
    }

    // Se r > 1, a e b não são coprimos, então não existe inverso modular.
    if r > 1 {
        return None; 
    }

    // Garante que o resultado t seja positivo.
    if t < 0 {
        t += b;
    }

    Some(t)
}

pub fn assinar_mensagem(mensagem: &str, chave_priv: (u64, u64)) -> (String, Vec<u64>) {
    let (d, n) = chave_priv;
    let msg_hash = sha::simple_sha256(mensagem.as_bytes());

    // assinamos cada bloco separado do hash pois o meu rsa com tipo limitado não consegue criptografar
    // 256 bits de uma vez (teríamos que usar uma biblioteca de big ints para isso). O mesmo acontece na verificação.
    let assinatura: Vec<u64> = msg_hash
        .iter()
        .map(|&partial_hash| {
            let m = partial_hash as u64;
            rsa_encrypt(m, d, n)
        })
        .collect();

    (mensagem.to_string(), assinatura)
}


pub fn verificar_assinatura(msg_assinada: (String, Vec<u64>), chave_pub: (u64, u64)) -> bool {
    let (e, n) = chave_pub;
    let (mensagem, assinatura) = msg_assinada;

    if assinatura.len() != 8 { return false; }

    let reconstructed_hash: [u32; 8] = assinatura
        .iter()
        .map(|&encripted_partial_hash| {
            let decripted_partial_hash = rsa_decrypt(encripted_partial_hash, e, n);
            decripted_partial_hash as u32
        })
        .collect::<Vec<u32>>()
        .try_into()
        .expect("Tamanho do vetor foi diferente de 8!");

    let msg_hash = sha::simple_sha256(mensagem.as_bytes());

    if msg_hash != reconstructed_hash {
        println!("    [DEBUG] Falha na verificação:");
        println!("    [DEBUG] Hash calculado: {:?}", sha::sha256_to_hex(msg_hash));
        println!("    [DEBUG] Hash recebido (descriptografado): {:?}", sha::sha256_to_hex(reconstructed_hash));
    }

    msg_hash == reconstructed_hash
    
}

// Converte a assinatura (um Vec de 8 blocos u64) para uma string hexadecimal mais "legível".
pub fn formatar_assinatura_hex(assinatura: &[u64]) -> String {
    let hex_parts: Vec<String> = assinatura
        .iter()
        .map(|bloco| {
            format!("{:016x}", bloco)
        })
        .collect();
    
    hex_parts.join(",")
}