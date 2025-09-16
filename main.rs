use anyhow::Result;
use bip39::Mnemonic;
use blake2::{Blake2bVar, Digest};
use blake2::digest::{Update, VariableOutput};
use ed25519_dalek::SigningKey;
use slip10_ed25519::derive_ed25519_private_key;
use rand::{rngs::OsRng, RngCore};
use std::env;
use std::sync::{Arc, Mutex, atomic::{AtomicBool, AtomicU64, Ordering}};
use std::thread;
use std::time::{Duration, Instant};
use bech32::{self, ToBase32, Variant};

#[derive(Debug, Clone)]
pub struct SuiWallet {
    pub address: String,
    pub public_key: String,
    pub private_key: String,
    pub mnemonic: String,
}

impl SuiWallet {
    fn encode_private_key(private_key_bytes: &[u8]) -> String {
        let mut data_to_encode = vec![0x00]; // Prepend signature scheme flag (0x00 for Ed25519)
        data_to_encode.extend_from_slice(private_key_bytes);

        bech32::encode(
            "suiprivkey",
            data_to_encode.to_base32(),
            Variant::Bech32
        ).expect("bech32 encoding failed")
    }

    pub fn generate() -> Result<Self> {
        Self::generate_with_prefix(None)
    }
    
    pub fn generate_with_prefix(prefix: Option<&str>) -> Result<Self> {
        Self::generate_with_prefix_verbose(prefix)
    }
    
    /// 估算生成特定前缀地址的难度
    pub fn estimate_difficulty(prefix: &str) -> f64 {
        // 每个十六进制字符有16种可能性
        // 所以前缀长度为n的地址，期望尝试次数为16^n
        16_f64.powi(prefix.len() as i32)
    }
    
    /// 显示前缀难度信息
    pub fn show_prefix_info(prefix: &str) {
        let difficulty = Self::estimate_difficulty(prefix);
        println!("前缀 '{}' 的难度信息:", prefix);
        println!("- 前缀长度: {} 个字符", prefix.len());
        println!("- 期望尝试次数: {:.0}", difficulty);
        
        if difficulty < 1000.0 {
            println!("- 难度级别: 简单 (通常几秒内完成)");
        } else if difficulty < 100_000.0 {
            println!("- 难度级别: 中等 (可能需要几分钟)");
        } else if difficulty < 10_000_000.0 {
            println!("- 难度级别: 困难 (可能需要很长时间)");
        } else {
            println!("- 难度级别: 极难 (不建议尝试)");
        }
        println!();
    }
    
    pub fn generate_with_prefix_verbose(prefix: Option<&str>) -> Result<Self> {
        match prefix {
            Some(target_prefix) => Self::generate_with_prefix_concurrent(target_prefix),
            None => Self::generate_single(),
        }
    }
    
    /// 单线程生成（无前缀要求）
    fn generate_single() -> Result<Self> {
        // 生成助记词
        let mut entropy = [0u8; 16]; // 128位熵用于12词助记词
        OsRng.fill_bytes(&mut entropy);
        let mnemonic = Mnemonic::from_entropy(&entropy)?;
        let seed = mnemonic.to_seed("");
        
        // 使用SLIP-10派生Ed25519私钥
         let derivation_path = &[
             0x8000002C, // 44' (hardened)
             0x80000310, // 784' (hardened, Sui币种代码)
             0x80000000, // 0' (hardened, 账户索引)
             0x80000000, // 0' (hardened, 变更索引)
             0x80000000, // 0' (hardened, 地址索引)
         ];
         let private_key_bytes = derive_ed25519_private_key(&seed, derivation_path);
        
        // 生成公钥
        let signing_key = SigningKey::from_bytes(&private_key_bytes);
        let public_key = signing_key.verifying_key();
        
        // 计算地址 - 使用BLAKE2b-256
        let mut hasher = Blake2bVar::new(32).unwrap(); // 32字节 = 256位
        hasher.update(&[0x00]); // Ed25519签名方案标识符
        hasher.update(public_key.as_bytes());
        let mut hash_result = [0u8; 32];
        hasher.finalize_variable(&mut hash_result).unwrap();
        
        // Sui地址是完整的32字节
        let address = format!("0x{}", hex::encode(hash_result));
        
        Ok(SuiWallet {
            address,
            public_key: hex::encode(public_key.as_bytes()),
            private_key: Self::encode_private_key(&private_key_bytes),
            mnemonic: mnemonic.to_string(),
        })
    }
    
    /// 并发生成（有前缀要求）
    fn generate_with_prefix_concurrent(target_prefix: &str) -> Result<Self> {
        let num_threads = std::thread::available_parallelism().map(|n| n.get()).unwrap_or(4);
        println!("使用 {} 个线程并发生成...", num_threads);
        
        let found = Arc::new(AtomicBool::new(false));
        let total_attempts = Arc::new(AtomicU64::new(0));
        let result = Arc::new(Mutex::new(None));
        let target_prefix = target_prefix.to_string();
        
        let start_time = Instant::now();
        
        // 启动进度显示线程
        let progress_found = Arc::clone(&found);
        let progress_attempts = Arc::clone(&total_attempts);
        let progress_handle = thread::spawn(move || {
            while !progress_found.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(500));
                let attempts = progress_attempts.load(Ordering::Relaxed);
                if attempts > 0 {
                    print!("\r已尝试 {} 次...", attempts);
                    use std::io::{self, Write};
                    io::stdout().flush().unwrap();
                }
            }
        });
        
        // 启动工作线程
        let mut handles = vec![];
        for _ in 0..num_threads {
            let found = Arc::clone(&found);
            let total_attempts = Arc::clone(&total_attempts);
            let result = Arc::clone(&result);
            let target_prefix = target_prefix.clone();
            
            let handle = thread::spawn(move || {
                let mut local_attempts = 0u64;
                
                while !found.load(Ordering::Relaxed) {
                    local_attempts += 1;
                    
                    // 每1000次更新全局计数器
                    if local_attempts % 1000 == 0 {
                        total_attempts.fetch_add(1000, Ordering::Relaxed);
                    }
                    
                    // 生成助记词
                    let mut entropy = [0u8; 16]; // 128位熵用于12词助记词
                    OsRng.fill_bytes(&mut entropy);
                    if let Ok(mnemonic) = Mnemonic::from_entropy(&entropy) {
                        let seed = mnemonic.to_seed("");
                        
                        // 使用SLIP-10派生Ed25519私钥
                         let derivation_path = &[
                             0x8000002C, // 44' (hardened)
                             0x80000310, // 784' (hardened, Sui币种代码)
                             0x80000000, // 0' (hardened, 账户索引)
                             0x80000000, // 0' (hardened, 变更索引)
                             0x80000000, // 0' (hardened, 地址索引)
                         ];
                         let private_key_bytes = derive_ed25519_private_key(&seed, derivation_path);
                        
                        // 生成公钥
                        let signing_key = SigningKey::from_bytes(&private_key_bytes);
                        let public_key = signing_key.verifying_key();
                        
                        // 计算地址 - 使用BLAKE2b-256
                        let mut hasher = Blake2bVar::new(32).unwrap(); // 32字节 = 256位
                        hasher.update(&[0x00]); // Ed25519签名方案标识符
                        hasher.update(public_key.as_bytes());
                        let mut hash_result = [0u8; 32];
                        hasher.finalize_variable(&mut hash_result).unwrap();
                        
                        // Sui地址是完整的32字节
                        let address = format!("0x{}", hex::encode(hash_result));
                        
                        // 检查是否符合前缀要求
                        if address[2..].starts_with(&target_prefix) {
                            // 找到匹配，设置标志并保存结果
                            found.store(true, Ordering::Relaxed);
                            total_attempts.fetch_add(local_attempts % 1000, Ordering::Relaxed);
                            
                            let wallet = SuiWallet {
                                address,
                                public_key: hex::encode(public_key.as_bytes()),
                                private_key: Self::encode_private_key(&private_key_bytes),
                                mnemonic: mnemonic.to_string(),
                            };
                            
                            let mut result_guard = result.lock().unwrap();
                            *result_guard = Some(wallet);
                            break;
                        }
                    }
                }
            });
            
            handles.push(handle);
        }
        
        // 等待所有线程完成
        for handle in handles {
            handle.join().unwrap();
        }
        
        // 停止进度显示线程
        progress_handle.join().unwrap();
        
        let elapsed = start_time.elapsed();
        let final_attempts = total_attempts.load(Ordering::Relaxed);
        
        println!("\n找到匹配地址！");
        println!("总共尝试了 {} 次", final_attempts);
        println!("耗时: {:.2} 秒", elapsed.as_secs_f64());
        println!("平均速度: {:.0} 次/秒", final_attempts as f64 / elapsed.as_secs_f64());
        
        let result_guard = result.lock().unwrap();
        result_guard.clone().ok_or_else(|| anyhow::anyhow!("未找到匹配的地址"))
    }
}

// 使用示例
fn main() -> Result<()> {
    let args: Vec<String> = env::args().collect();
    
    println!("=== Sui钱包生成器 ===");
    
    // 检查命令行参数
    if args.len() > 1 {
        let prefix = &args[1];
        
        // 验证前缀只包含十六进制字符
        if !prefix.chars().all(|c| c.is_ascii_hexdigit()) {
            println!("错误: 前缀只能包含十六进制字符 (0-9, a-f, A-F)");
            return Ok(());
        }
        
        // 显示难度信息
        println!("\n目标前缀: {}", prefix);
        SuiWallet::show_prefix_info(prefix);
        
        // 询问用户是否继续
        if SuiWallet::estimate_difficulty(prefix) > 100_000.0 {
            println!("警告: 这个前缀的难度很高，可能需要很长时间！");
            println!("建议使用较短的前缀 (1-3个字符)。");
            println!("如果要继续，请再次运行程序并添加 --force 参数。");
            
            if args.len() < 3 || args[2] != "--force" {
                return Ok(());
            }
        }
        
        println!("开始生成前缀为 '{}' 的钱包...", prefix);
        let wallet = SuiWallet::generate_with_prefix(Some(prefix))?;
        println!("\n✅ 成功生成钱包!");
        println!("地址: {}", wallet.address);
        println!("公钥: {}", wallet.public_key);
        println!("私钥: {}", wallet.private_key);
        println!("助记词: {}", wallet.mnemonic);
        
    } else {
        // 没有参数时显示演示
        println!("\n使用方法:");
        println!("  cargo run --bin sui_wallet [前缀]     # 生成指定前缀的地址");
        println!("  cargo run --bin sui_wallet            # 显示演示");
        println!("\n示例:");
        println!("  cargo run --bin sui_wallet a          # 生成以'a'开头的地址");
        println!("  cargo run --bin sui_wallet abc        # 生成以'abc'开头的地址");
        
        // 生成普通钱包
        println!("\n1. 生成普通钱包:");
        let wallet = SuiWallet::generate()?;
        println!("地址: {}", wallet.address);
        println!("公钥: {}", wallet.public_key);
        println!("私钥: {}", wallet.private_key);
        println!("助记词: {}", wallet.mnemonic);
        
        // 显示不同前缀的难度信息
        println!("\n2. 前缀难度分析:");
        let prefixes = ["a", "ab", "abc", "1234"];
        for prefix in &prefixes {
            SuiWallet::show_prefix_info(prefix);
        }
        
        // 生成特定前缀的钱包 (选择简单的前缀)
        println!("3. 生成前缀为'a'的钱包 (简单难度):");
        let prefix_wallet = SuiWallet::generate_with_prefix(Some("a"))?;
        println!("地址: {}", prefix_wallet.address);
        println!("公钥: {}", prefix_wallet.public_key);
        println!("私钥: {}", prefix_wallet.private_key);
        println!("助记词: {}", prefix_wallet.mnemonic);
        
        println!("\n提示: 如果要尝试更长的前缀，请注意难度会指数级增长！");
    }
    
    Ok(())
}