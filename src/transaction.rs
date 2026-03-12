use std::{fmt::{self}, io::{BufRead, Error as ioError, Write}, vec};
use serde::{Serialize, Serializer, ser::{SerializeSeq, SerializeStruct}};
use sha2::{Sha256, Digest};

#[derive(Debug)]
pub enum Error {
    Io(std::io::Error),
    FromHex(hex::FromHexError),
    UnsupportedSegwitFlag(u8),
    ParseFailed(&'static str),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        match *self {
            Self::Io(ref e) => write!(f, "IO Error is {}", e),
            Self::FromHex(ref e) => write!(f, "FromHex Error is {}", e),
            Self::UnsupportedSegwitFlag(e) => write!(f, "Unsupported segwit flag error is {}", e),
            Self::ParseFailed(e) => write!(f, "parse failed: {}", e),
        }
    }
}

impl std::error::Error for Error {}

#[derive(Debug)]
pub struct Transaction {
    // pub transaction_id: Txid,
    pub version: u32,
    pub inputs: Vec<TxIn>,
    pub outputs: Vec<TxOut>,
    pub lock_time: u32
}

impl Serialize for Transaction {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer {
        let mut tx = serializer.serialize_struct("Transaction", 5)?;
        tx.serialize_field("transaction_id", &self.compute_txid())?;
        tx.serialize_field("version", &self.version)?;
        tx.serialize_field("inputs", &self.inputs)?;
        tx.serialize_field("outputs", &self.outputs)?;
        tx.serialize_field("lock_time", &self.lock_time)?;
        tx.end()
    }
}

impl Transaction {
    pub fn compute_txid(&self) -> Txid {
        let mut txid_data = Vec::new();
        self.version.consensus_encode(&mut txid_data).unwrap();
        self.inputs.consensus_encode(&mut txid_data).unwrap();
        self.outputs.consensus_encode(&mut txid_data).unwrap();
        self.lock_time.consensus_encode(&mut txid_data).unwrap();

        Txid::from_raw_transaction(txid_data).unwrap()
    }
}

#[derive(Debug)]
pub struct Txid([u8; 32]);

impl Txid {
    pub fn from_hash(bytes: [u8; 32]) -> Txid {
        Txid(bytes)
    }

    pub fn from_raw_transaction(tx: Vec<u8>) -> Result<Txid, Error> {
        let mut hasher = Sha256::new();
        hasher.update(tx);
        let hash1 = hasher.finalize();

        let mut hasher = Sha256::new();
        hasher.update(hash1);
        let hash2 = hasher.finalize();


        Ok(Txid::from_hash(hash2.into()))
    }

    pub fn to_hash(&self) -> [u8; 32] {
        self.0
    }
}

impl Serialize for Txid {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer {
        let mut bytes = self.0.clone();
        bytes.reverse();
        serializer.serialize_str(&hex::encode(bytes))
    }
}

#[derive(Debug)]
pub struct TxIn {
    pub txid: Txid,
    pub vout: u32,
    pub script_sig: String,
    pub sequence: u32,
    pub witness: Witness
}

impl Serialize for TxIn {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer {
        let mut txin = serializer.serialize_struct("TxIn", 5)?;
        txin.serialize_field("txid", &self.txid)?;
        txin.serialize_field("vout", &self.vout)?;
        txin.serialize_field("script_sig", &self.script_sig)?;
        
        if !&self.witness.is_empty() {
            txin.serialize_field("txinwitness", &self.witness)?;
        }
        txin.serialize_field("sequence", &self.sequence)?;

        txin.end()
    }
}

#[derive(Debug)]
pub struct Witness {
    pub content: Vec<Vec<u8>>
}

impl Witness {
    fn new() -> Self {
        Witness { content: vec![] }
    }

    fn is_empty(&self) -> bool {
        self.content.is_empty()
    }
}

impl Serialize for Witness {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
        where
            S: Serializer {
        let mut seq = serializer.serialize_seq(Some(self.content.len()))?;

        for element in self.content.iter() {
            seq.serialize_element(&hex::encode(element))?;
        }

        seq.end()
    }
}

#[derive(Debug, Serialize)]
pub struct Amount(pub u64);

impl Amount {
    pub fn from_sat(satoshi: u64) -> Amount {
        Amount(satoshi)
    }
}

pub trait BitcoinValue {
    fn to_btc(&self) -> f64;
}

impl BitcoinValue for Amount {
    fn to_btc(&self) -> f64 {
        self.0 as f64 / 100_000_000.0
    }
}

#[derive(Debug, Serialize)]
pub struct TxOut {
    #[serde(serialize_with = "as_btc")]
    pub amount: Amount,
    pub script_pubkey: String
}

pub fn as_btc<S: Serializer, T: BitcoinValue>(t: &T, s: S) -> Result<S::Ok, S::Error> {
    let btc = t.to_btc();
    s.serialize_f64(btc)
}

#[derive(Debug, Serialize)]
pub struct CompactSize(pub u64);

pub trait Decodable: Sized {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error>;
}

impl Decodable for u8 {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let mut buffer = [0; 1];
        r.read_exact(&mut buffer).map_err(Error::Io)?;
        Ok(u8::from_le_bytes(buffer))
    }
}

impl Decodable for u16 {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let mut buffer = [0; 2];
        r.read_exact(&mut buffer).map_err(Error::Io)?;
        Ok(u16::from_le_bytes(buffer))
    }
}

impl Decodable for u32 {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let mut buffer = [0; 4];
        // r.read_exact(&mut buffer).map_err(|e| -> Err)?;
        r.read_exact(&mut buffer).map_err(Error::Io)?;
        Ok(u32::from_le_bytes(buffer))
    }
}

impl Decodable for u64 {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let mut buffer = [0; 8];
        // r.read_exact(&mut buffer).map_err(|e| -> Err)?;
        r.read_exact(&mut buffer).map_err(Error::Io)?;
        Ok(u64::from_le_bytes(buffer))
    }
}

impl Decodable for CompactSize {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let compact_size = u8::consensus_decode(r)?;

        match compact_size {
            0..253 => Ok(CompactSize(compact_size as u64)),
            253 => {
                // let mut buffer = [0; 2];
                // transaction_bytes.read(&mut buffer)?;
                // Ok(u16::from_le_bytes(buffer) as u64)
                Ok(CompactSize(u16::consensus_decode(r)? as u64))
            },
            254 => {
                // let mut buffer = [0; 4];
                // transaction_bytes.read(&mut buffer)?;
                // Ok(u32::from_le_bytes(buffer) as u64)
                Ok(CompactSize(u32::consensus_decode(r)? as u64))
            },
            255 => {
                // let mut buffer = [0; 8];
                // transaction_bytes.read(&mut buffer)?;
                // Ok(u64::from_le_bytes(buffer))
                Ok(CompactSize(u64::consensus_decode(r)?))
            }
        }
    }
}

impl Decodable for String {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let len = CompactSize::consensus_decode(r)?.0 as usize;
        let mut buffer = vec![0_u8; len];
        r.read_exact(&mut buffer).map_err(Error::Io)?;
        Ok(hex::encode(buffer))
    }
}

impl Decodable for Witness {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let mut witness_items = vec![];

        let count = u8::consensus_decode(r)?;
        for _ in 0..count {
            let len = CompactSize::consensus_decode(r)?.0;
            let mut buffer = vec![0; len as usize];
            r.read_exact(&mut buffer).map_err(Error::Io)?;
            witness_items.push(buffer);
        }

        Ok(Witness { content: witness_items })
    }
}

// impl Decodable for Vec<u8> {
//     fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
//         let data_len = CompactSize::consensus_decode(r)?.0 as usize;

//         let mut data = Vec::with_capacity(data_len);

//         for _ in 0..data_len {
//             data.push(u8::consensus_decode(r)?);
//         }

//         Ok(data)
//     }
// }

impl Decodable for Vec<TxIn> {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let input_count = CompactSize::consensus_decode(r)?.0 as usize;

        let mut inputs = Vec::with_capacity(input_count);
        
        for _ in 0..input_count {
            inputs.push(TxIn::consensus_decode(r)?);
        }

        Ok(inputs)
    }
}

impl Decodable for Vec<TxOut> {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let output_count = CompactSize::consensus_decode(r)?.0 as usize;

        let mut outputs = Vec::with_capacity(output_count);

        for _ in 0..output_count {
            outputs.push(TxOut::consensus_decode(r)?);
        }

        Ok(outputs)
    }
}

impl Decodable for Txid {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let mut buffer = [0_u8; 32];
        r.read_exact(&mut buffer).map_err(Error::Io)?;

        Ok(Txid::from_hash(buffer))
    }
}

impl Decodable for TxIn {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let txid = Txid::consensus_decode(r)?;
        let vout = u32::consensus_decode(r)?;
        let script_sig = String::consensus_decode(r)?;
        let sequence = u32::consensus_decode(r)?;

        Ok(TxIn { txid, vout, script_sig, sequence, witness: Witness::new() })
    }
}

impl Decodable for Amount {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let amount = u64::consensus_decode(r)?;
        Ok(Amount(amount))
    }
}

impl Decodable for TxOut {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let amount = Amount::consensus_decode(r)?;
        let script_pubkey = String::consensus_decode(r)?;

        Ok(TxOut { amount, script_pubkey })
    }
}

impl Decodable for Transaction {
    fn consensus_decode<R: BufRead>(r: &mut R) -> Result<Self, Error> {
        let version = u32::consensus_decode(r)?;
        let inputs = Vec::<TxIn>::consensus_decode(r)?;

        if inputs.is_empty() {
            let segwit_flag = u8::consensus_decode(r)?;

            match segwit_flag {
                1 => {
                    let mut inputs = Vec::<TxIn>::consensus_decode(r)?;
                    let outputs = Vec::<TxOut>::consensus_decode(r)?;

                    for tx in inputs.iter_mut() {
                        tx.witness = Witness::consensus_decode(r)?;
                    }
                    if !inputs.is_empty() && inputs.iter().all(|input| input.witness.is_empty()) {
                        Err(Error::ParseFailed("Witness flag set but no witness present"))
                    } else {
                        Ok(
                            Transaction { version, inputs, outputs, lock_time: u32::consensus_decode(r)? }
                        )
                    }
                },
                x => Err(Error::UnsupportedSegwitFlag(x))
            }
        } else {
            let outputs = Vec::<TxOut>::consensus_decode(r)?;
            let lock_time = u32::consensus_decode(r)?;
            Ok(Transaction { version, inputs, outputs, lock_time })
        }

    }
}

pub trait Encodable {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error>;
}

impl Encodable for u8 {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let b = self.to_le_bytes();
        let len = w.write(b.as_slice()).map_err(Error::Io)?;
        Ok(len)
    }
}

impl Encodable for u16 {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let b = self.to_le_bytes();
        let len = w.write(b.as_slice()).map_err(Error::Io)?;
        Ok(len)
    }
}

impl Encodable for u32 {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let b = self.to_le_bytes();
        let len = w.write(b.as_slice()).map_err(Error::Io)?;
        Ok(len)
    }
}

impl Encodable for u64 {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let b = self.to_le_bytes();
        let len = w.write(b.as_slice()).map_err(Error::Io)?;
        Ok(len)
    }
}

impl Encodable for CompactSize {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let size = self.0;

        match size {
            0..=0xFC => {
                (size as u8).consensus_encode(w)?;
                Ok(1)
            },
            253..=0xFFFF => {
                w.write([0xFD].as_slice()).map_err(Error::Io)?;
                (size as u16).consensus_encode(w)?;
                Ok(3)
            },
            0x10000..0xFFFFFFFF => {
                w.write([0xFE].as_slice()).map_err(Error::Io)?;
                (size as u32).consensus_encode(w)?;
                Ok(5)
            },
            _ => {
                w.write([0xFF].as_slice()).map_err(Error::Io)?;
                size.consensus_encode(w)?;
                Ok(9)
            },
        }
    }
}

impl Encodable for String {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let b = hex::decode(self).map_err(Error::FromHex)?;
        let compact_size_len = CompactSize(b.len() as u64).consensus_encode(w)?;
        let str = w.write(&b).map_err(Error::Io)?;
        Ok(compact_size_len + str)
    }
}

impl Encodable for Vec<TxIn> {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let input_count = CompactSize(self.len() as u64).consensus_encode(w)?;
        let mut len = 0;

        for tx in self.iter() {
            len += tx.consensus_encode(w)?;
        }
        Ok(input_count + len)
    }
}

impl Encodable for Vec<TxOut> {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let output_count = CompactSize(self.len() as u64).consensus_encode(w)?;

        let mut len = 0;

        for tx in self.iter() {
            len += tx.consensus_encode(w)?;
        }

        Ok(output_count + len)
    }
}

impl Encodable for Txid {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let b = self.to_hash();
        Ok(w.write(b.as_slice()).map_err(Error::Io)?)
    }
}

impl Encodable for TxIn {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let mut len: usize = 0;
        len += self.txid.consensus_encode(w)?;
        len += self.vout.consensus_encode(w)?;
        len += self.script_sig.consensus_encode(w)?;
        len += self.sequence.consensus_encode(w)?;

        Ok(len)
    }
}

impl Encodable for TxOut {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let mut len = 0;
        len += self.amount.consensus_encode(w)?;
        len += self.script_pubkey.consensus_encode(w)?;

        Ok(len)
    }
}

impl Encodable for Amount {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let raw_amt = self.0;
        Ok(raw_amt.consensus_encode(w)?)
    }
}

impl Encodable for Transaction {
    fn consensus_encode<W: Write>(&self, w: &mut W) -> Result<usize, Error> {
        let mut len = 0;
        len += self.version.consensus_encode(w)?;
        len += self.inputs.consensus_encode(w)?;
        len += self.outputs.consensus_encode(w)?;
        len += self.lock_time.consensus_encode(w)?;
        Ok(len)
    }
}





// #[cfg(test)]
// mod test {
//     use std::error::Error;

//     use crate::read_compact_size;

//     #[test]
//     fn test_read_compact_size() -> Result<(), Box<dyn Error>> {
//         let mut bytes = [1_u8].as_slice();
//         let count = read_compact_size(&mut bytes)?;
//         assert_eq!(count, 1_u64);

//         let mut bytes = [253_u8, 0, 1].as_slice();
//         let count = read_compact_size(&mut bytes)?;
//         assert_eq!(count, 256_u64);

//         let mut bytes = [254_u8, 0, 1, 0, 1].as_slice();
//         let count = read_compact_size(&mut bytes)?;
//         assert_eq!(count, 16_777_472_u64);

//         let mut bytes = [255_u8, 0, 1, 0, 1, 0, 1, 0, 1].as_slice();
//         let count = read_compact_size(&mut bytes)?;
//         assert_eq!(count, 72058693566333184);

//         let hex = "fd204e";
//         let tx_bytes = hex::decode(hex)?;
//         let mut bytes = tx_bytes.as_slice();
//         let input_count = read_compact_size(&mut bytes)?;
//         assert_eq!(input_count, 20_000);
//         Ok(())
//     }
// }