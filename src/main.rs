mod rsa;
mod sha;
use std::env;      
use std::fs;        
use std::process;   
use std::io::{self, Write};      
use std::str;       

fn main() {
    let args: Vec<String> = env::args().collect();

    // --- 1. Validação de Argumentos ---
    if args.len() < 2 {
        eprintln!("[ERRO] Erro: Nenhum modo fornecido.");
        eprintln!("   [SISTEMA] Uso: {} <modo> [caminho]", args[0]);
        eprintln!("   [SISTEMA] Modos:");
        eprintln!("   [SISTEMA]   -t (A mensagem será digitada)");
        eprintln!("   [SISTEMA]   -f /caminho/do/arquivo (A mensagem está em um arquivo)");
        process::exit(1);
    }

    let mode = &args[1];

    println!(">>>> SISTEMA DE ASSINATURA DIGITAL (RSA + SHA256 SIMPLIFICADOS) <<<<");

    // Gerando as chaves...
    println!("[SISTEMA] Gerando as suas chaves RSA...");
    let (p, q) = rsa::generate_rsa_primes();
    let n: u64 = p as u64 * q as u64;

    print!("[SISTEMA] Escolha um 'e' ou pressione Enter para usar o padrão (65537, recomendado): ");
    let mut escolher_e = String::new();
    // print!(">>> ");
    io::stdout().flush().expect("[ERRO] Erro ao dar flush no stdout.");
    io::stdin().read_line(&mut escolher_e).expect("[ERRO] Erro ao ler a linha.");

    let e: i128 = match escolher_e.trim() {
        "" => 65537,
        num_str => match num_str.parse::<i128>() {
            Ok(num) => num,
            Err(e) => {
                println!("[ERRO] Erro na sua escolha do 'e' = {}, usando o padrão...", e);
                65537
            }
        },
    };
    
    let z = (p - 1) as i128 * (q - 1) as i128;
    let d: u64 = match rsa::inverso_modular(e, z) {
        Some(d) => d.try_into().unwrap_or(0), 
        None => 0,
    };

    if d == 0 {
        println!("[ERRO] Erro fatal: Não foi possível gerar o inverso modular 'd'. Tente rodar de novo.");
        return;
    }

    let chave_priv = (d, n);
    let chave_pub = (e as u64, n);
    println!("[SISTEMA] Chave pública: (e = {}, n = {})", chave_pub.0, chave_pub.1);
    
    let msg: String; 

    match mode.as_str() {
        "-t" => {
            print!("[SISTEMA] Modo: Texto - Digite a sua mensagem e pressione Enter: ");
            io::stdout().flush().expect("[ERRO] Erro ao dar flush no stdout.");
            let mut input_msg = String::new();
            io::stdin() 
                .read_line(&mut input_msg)
                .expect("[ERRO] Erro ao ler.");

            if input_msg.trim().is_empty() {
                println!("[SISTEMA] Nada foi digitado, utilizando mensagem padrão: 'Minha mensagem teste'");
                msg = "Minha mensagem teste".to_string();
            } else {
                msg = input_msg.trim().to_string(); 
            }
            rodar(&msg, chave_priv, chave_pub);
        }
        "-f" => {
            if args.len() < 3 {
                eprintln!("[ERRO] Erro: Modo -f requer um segundo argumento com o caminho do arquivo.");
                process::exit(1);
            }
            let caminho = &args[2];
            println!("[SISTEMA] Modo: Arquivo - Lendo o conteúdo de '{}'...", caminho);
            
            let msg_bytes = match fs::read(caminho) {
                Ok(bytes) => bytes,
                Err(e) => {
                    eprintln!("[SISTEMA] Erro ao ler o arquivo '{}': {}", caminho, e);
                    process::exit(1);
                }
            };

            match str::from_utf8(&msg_bytes) {
                Ok(msg_str) => rodar(msg_str.trim(), chave_priv, chave_pub),
                Err(e) => println!("[ERRO] Erro ao converter bytes do arquivo para str: {}", e),
            } 
        }
        _ => {
            eprintln!("[ERRO] Erro: modo desconhecido '{}'. Use -t ou -f.", mode);
            process::exit(1);
        }
    }
}

fn rodar(msg: &str, chave_priv: (u64, u64), chave_pub: (u64, u64)) {
    // Assinatura
    println!("\n[SISTEMA] Assinando a mensagem original...");
    let msg_assinada = rsa::assinar_mensagem(msg, chave_priv);
    let assinatura = &msg_assinada.1;
    println!("[SISTEMA] Mensagem Original: \"{}\"", msg_assinada.0);
    println!("[SISTEMA] Assinatura gerada: {}\n", rsa::formatar_assinatura_hex(assinatura));

    // Verificação
    println!("[SISTEMA] Verificando mensagem original....");
    
    let valido = rsa::verificar_assinatura(msg_assinada.clone(), chave_pub);
    if valido {
        println!("[RESPOSTA] 🟢 Assinatura VÁLIDA!");
    } else {
        println!("[RESPOSTA] 🔴 Assinatura INVÁLIDA! (Algo deu errado no código)");
    }

    // Verificação iterativa
    println!("\n>>>> VERIFICAÇÃO ITERATIVA <<<<");
    println!("[SISTEMA] A assinatura original foi guardada.");
    
    loop { 
        println!("===========================================================================");
        print!("[SISTEMA] Digite uma nova mensagem para verificar contra a assinatura original (ou 'sair' para Sair): ");
        io::stdout().flush().expect("[ERRO] Erro ao dar flush no stdout.");
        let mut msg_teste = String::new();
        io::stdin() 
            .read_line(&mut msg_teste)
            .expect("[ERRO] Erro ao ler.");

        let msg_teste_limpa = msg_teste.trim();

        // Condição de saída
        if msg_teste_limpa.to_lowercase() == "sair" {
            println!("[SISTEMA] Encerrando...");
            break;
        }

        // Roda a verificação com a nova mensagem, mas a assinatura ANTIGA
        let valido_falso = rsa::verificar_assinatura(
            (msg_teste_limpa.to_string(), assinatura.to_vec()), 
            chave_pub
        );
        
        if valido_falso {
            println!("[RESPOSTA] 🔁✔️  Assinatura VÁLIDA! (A mensagem digitada é idêntica à original)");
        } else {
            println!("[RESPOSTA] 🔁❌ Assinatura INVÁLIDA! (A mensagem digitada é diferente da original)");
        }
    }
}

