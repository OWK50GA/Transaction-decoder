use clap::{Parser};
use std::io::{Error as ioError, Read};
use std::error::Error;
use serde_json;
mod transaction;
use transaction::{Amount, Input, Output, Transaction, Txid};
use sha2::{Digest, Sha256};

#[derive(Parser)]
#[command(name = "Transaction Decoder")]
#[command(version = "1.0.0")]
#[command(about = "Bitcoin Transactions", long_about = None)]
struct Cli {
    #[arg(
        required = true,
        help = "(string, required) Raw Transaction Hex"
    )]
    transaction_hex: String,
}

fn decode(transaction_hex: &str) -> Result<String, Box<dyn Error>> {
    let tx_bytes = hex::decode(transaction_hex).map_err(|e| format!("Hex decode error: {}", e))?;
    let mut bytes_slice = tx_bytes.as_slice();
    let version = read_u32(&mut bytes_slice)?;
    let input_count = read_compact_size(&mut bytes_slice)?;
    // println!("{version}");
    // println!("{input_count}");

    let mut inputs = vec![];
    
    for _ in 0..input_count {
        let txid = read_txid(&mut bytes_slice)?;
        let output_index = read_u32(&mut bytes_slice)?;
        let script_sig = read_script(&mut bytes_slice)?;
        let sequence_number = read_u32(&mut bytes_slice)?;

        let input = Input { txid, output_index, script_sig, sequence_number };
        inputs.push(input);
    }

    let output_count = read_compact_size(&mut bytes_slice)?;
    let mut outputs = vec![];

    for _ in 0..output_count {
        let amount = read_amount(&mut bytes_slice)?;
        let script_pubkey = read_script(&mut bytes_slice)?;

        outputs.push(Output { amount, script_pubkey });
    }

    let locktime = read_u32(&mut bytes_slice)?;

    let transaction_id = hash_raw_transaction(&tx_bytes)?;

    let transaction = Transaction {
        transaction_id,
        version, 
        inputs, 
        outputs, 
        locktime, 
    };

    Ok(serde_json::to_string_pretty(&transaction)?)

    // println!("Transaction: {}", json_transaction);
    // Ok(())
}

fn main() {
    // println!("Hello, world!");
    let cli = Cli::parse();
    // let transaction_hex = "010000000242d5c1d6f7308bbe95c0f6e1301dd73a8da77d2155b0773bc297ac47f9cd7380010000006a4730440220771361aae55e84496b9e7b06e0a53dd122a1425f85840af7a52b20fa329816070220221dd92132e82ef9c133cb1a106b64893892a11acf2cfa1adb7698dcdc02f01b0121030077be25dc482e7f4abad60115416881fe4ef98af33c924cd8b20ca4e57e8bd5feffffff75c87cc5f3150eefc1c04c0246e7e0b370e64b17d6226c44b333a6f4ca14b49c000000006b483045022100e0d85fece671d367c8d442a96230954cdda4b9cf95e9edc763616d05d93e944302202330d520408d909575c5f6976cc405b3042673b601f4f2140b2e4d447e671c47012103c43afccd37aae7107f5a43f5b7b223d034e7583b77c8cd1084d86895a7341abffeffffff02ebb10f00000000001976a9144ef88a0b04e3ad6d1888da4be260d6735e0d308488ac508c1e000000000017a91476c0c8f2fc403c5edaea365f6a284317b9cdf7258700000000";

    match decode(&cli.transaction_hex) {
        Ok(t) => println!("{t}"),
        Err(e) => println!("{e}")
    }
}

fn read_u32(transaction_bytes: &mut &[u8]) -> Result<u32, ioError> {
    let mut version_buf = [0; 4];
    transaction_bytes.read(&mut version_buf)?;
    Ok(u32::from_le_bytes(version_buf))
}

fn read_amount(transaction_bytes: &mut &[u8]) -> Result<Amount, ioError> {
    let mut u64_buf = [0_u8; 8];
    transaction_bytes.read(&mut u64_buf)?;
    Ok(Amount::from_sat(u64::from_le_bytes(u64_buf)))
}

fn read_compact_size(transaction_bytes: &mut &[u8]) -> Result<u64, ioError> {
    let mut compact_size = [0_u8; 1];
    transaction_bytes.read(&mut compact_size)?;

    match compact_size[0] {
        0..253 => Ok(compact_size[0] as u64),
        253 => {
            let mut buffer = [0; 2];
            transaction_bytes.read(&mut buffer)?;
            Ok(u16::from_le_bytes(buffer) as u64)
        },
        254 => {
            let mut buffer = [0; 4];
            transaction_bytes.read(&mut buffer)?;
            Ok(u32::from_le_bytes(buffer) as u64)
        },
        255 => {
            let mut buffer = [0; 8];
            transaction_bytes.read(&mut buffer)?;
            Ok(u64::from_le_bytes(buffer))
        }
    }
}

fn read_txid(transaction_bytes: &mut &[u8]) -> Result<Txid, ioError> { 
    let mut id_buf = [0_u8; 32];
    transaction_bytes.read(&mut id_buf)?;
    Ok(Txid::from_bytes(id_buf))
}

fn read_script(transaction_bytes: &mut &[u8]) -> Result<String, ioError> {
    let script_size = read_compact_size(transaction_bytes)? as usize;
    let mut script_buf = vec![0_u8; script_size];
    transaction_bytes.read(&mut script_buf)?;
    Ok(hex::encode(script_buf))
}

fn hash_raw_transaction(raw_transaction: &[u8]) -> Result<Txid, ioError> {
    let mut hasher = Sha256::new();
    hasher.update(raw_transaction);
    let hash1 = hasher.finalize();

    let mut hasher = Sha256::new();
    hasher.update(hash1);
    let hash2 = hasher.finalize();


    Ok(Txid::from_bytes(hash2.into()))
}

#[cfg(test)]
mod test {
    use std::error::Error;

    use crate::read_compact_size;

    #[test]
    fn test_read_compact_size() -> Result<(), Box<dyn Error>> {
        let mut bytes = [1_u8].as_slice();
        let count = read_compact_size(&mut bytes)?;
        assert_eq!(count, 1_u64);

        let mut bytes = [253_u8, 0, 1].as_slice();
        let count = read_compact_size(&mut bytes)?;
        assert_eq!(count, 256_u64);

        let mut bytes = [254_u8, 0, 1, 0, 1].as_slice();
        let count = read_compact_size(&mut bytes)?;
        assert_eq!(count, 16_777_472_u64);

        let mut bytes = [255_u8, 0, 1, 0, 1, 0, 1, 0, 1].as_slice();
        let count = read_compact_size(&mut bytes)?;
        assert_eq!(count, 72058693566333184);

        let hex = "fd204e";
        let tx_bytes = hex::decode(hex)?;
        let mut bytes = tx_bytes.as_slice();
        let input_count = read_compact_size(&mut bytes)?;
        assert_eq!(input_count, 20_000);
        Ok(())
    }
}