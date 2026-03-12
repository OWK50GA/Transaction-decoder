use std::error::Error;
mod transaction;
use transaction::*;

use crate::transaction::Decodable;

pub fn decode(transaction_hex: &str) -> Result<String, Box<dyn Error>> {
    let tx_bytes = hex::decode(transaction_hex).map_err(|e| format!("Hex decode error: {}", e))?;
    let transaction = Transaction::consensus_decode(&mut tx_bytes.as_slice())?;
    Ok(serde_json::to_string_pretty(&transaction)?)

    // println!("Transaction: {}", json_transaction);
    // Ok(())
}