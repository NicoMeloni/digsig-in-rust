
fn simple_sha256_compression(chunk: &[u8], state: &mut [u32; 8]) {
    // Apenas converte os 64 bytes do chunk em 16 palavras de 32 bits (Big-Endian)
    let mut m = [0u32; 16];

    for i in 0..16 {
        let start = i * 4;
        m[i] = u32::from_be_bytes(chunk[start..start + 4].try_into().unwrap());
    }

    // Inicializa as variáveis de trabalho com o estado atual.
    let mut a = state[0];
    let mut b = state[1];
    let mut c = state[2];
    let mut d = state[3];
    let mut e = state[4];
    let mut f = state[5];
    let mut g = state[6];
    let mut h = state[7];

    // Constante única para fins de simplificação (no SHA real, são várias)
    const K: u32 = 0x5A827999; 

    // Loop principal que mistura tudo loucamente.
    for i in 0..16 { 
        // T1 e T2 são as variáveis temporárias de cada rodada. 
        // T1 = h + Sigma1(e) + Ch(e, f, g) + K + W[i]
        let t1 = h.wrapping_add(big_sigma1(e))
                  .wrapping_add(ch(e, f, g))
                  .wrapping_add(K)      
                  .wrapping_add(m[i]); 
        
        // T2 = Sigma0(a) + Maj(a, b, c)
        let t2 = big_sigma0(a).wrapping_add(maj(a, b, c));

        // Embaralhamento dos registradores  (similar ao SHA-256 original).
        h = g;
        g = f;
        f = e;
        e = d.wrapping_add(t1); // e = d + t1
        d = c;
        c = b;
        b = a;
        a = t1.wrapping_add(t2); // a = t1 + t2
        // println!("R{:02}: {:08x} {:08x} ... {:08x}", i, a, b, h);
    }

    // Soma o resultado de volta ao estado original.
    state[0] = state[0].wrapping_add(a);
    state[1] = state[1].wrapping_add(b);
    state[2] = state[2].wrapping_add(c);
    state[3] = state[3].wrapping_add(d);
    state[4] = state[4].wrapping_add(e);
    state[5] = state[5].wrapping_add(f);
    state[6] = state[6].wrapping_add(g);
    state[7] = state[7].wrapping_add(h);

}

pub fn simple_sha256(message: &[u8]) -> [u32; 8] {
    // Valores iniciais do hash, são 8 partes de 32 bits (somando 256 bits). 
    // Eles vêm das partes fracionárias das raízes quadradas dos primeiros 8 números primos (peguei na internet).
    let mut state: [u32; 8] = [
        0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
        0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19
    ];

    let mut padded = message.to_vec();
    let len_bits = (message.len() as u64) * 8; // Comprimento original em bits.

    // Aqui começa o processo de padding...
    padded.push(0x80); // Adiciona o bit byte 0x80 ao final.
    // Vamos testando se, ao adicionar 8 bytes, teremos um múltiplo de 64 (bytes). Se temos, significa que, ao aumentar o
    // tamanho de padded em 8, teremos o fim do bloco. Então paramos de adicionar 0x00 pois vamos precisar desse espaço no final.
    while (padded.len() + 8) % 64 != 0 {
        padded.push(0x00);
    }

    // Aqui adicionamos o comprimento do bloco nos últimos 8 bytes que foram reservados no loop anterior.
    padded.extend_from_slice(&len_bits.to_be_bytes());

    // Aqui começa o processo principal.
    // Iteramos por padded em blocos de 64 bytes.
    for chunk in padded.chunks_exact(64) {
        // Converte o slice para um array de tamanho fixo 64.
        let block: &[u8; 64] = chunk.try_into().expect("Erro no padding");
        // Aqui passamos o bloco que será usado para tratar state. 
        simple_sha256_compression(block, &mut state);
    }

    state
}

pub fn sha256_to_hex(hash: [u32; 8]) -> String {
    let mut hex_output = String::new();
    for &word in hash.iter() {
        hex_output.push_str(&format!("{:08x}", word));
    }
    hex_output
}

fn ch(x: u32, y: u32, z: u32) -> u32 { (x & y) ^ (!x & z) }
fn maj(x: u32, y: u32, z: u32) -> u32 { (x & y) ^ (x & z) ^ (y & z) }
fn big_sigma0(x: u32) -> u32 { x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22) }
fn big_sigma1(x: u32) -> u32 { x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25) }