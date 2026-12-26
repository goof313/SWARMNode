//! Append-only block storage with an in-memory index.

use std::fs::{File, OpenOptions};
use std::io::{BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};
use swq_chain::Block;

pub struct Store {
    path: PathBuf,
    file: File,
    /// Byte offset of each block, indexed by height.
    offsets: Vec<u64>,
}

impl Store {
    pub fn open(dir: &Path) -> std::io::Result<Self> {
        std::fs::create_dir_all(dir)?;
        let path = dir.join("blocks.dat");
        let file = OpenOptions::new().create(true).read(true).append(true).open(&path)?;
        let mut s = Store { path, file, offsets: Vec::new() };
        s.reindex()?;
        Ok(s)
    }

    /// Scan the file and rebuild the height -> offset index.
    fn reindex(&mut self) -> std::io::Result<()> {
        self.offsets.clear();
        let f = File::open(&self.path)?;
        let len = f.metadata()?.len();
        let mut r = BufReader::new(f);
        let mut pos: u64 = 0;
        let mut lenbuf = [0u8; 4];
        while pos + 4 <= len {
            r.seek(SeekFrom::Start(pos))?;
            if r.read_exact(&mut lenbuf).is_err() {
                break;
            }
            let blen = u32::from_le_bytes(lenbuf) as u64;
            if blen == 0 || pos + 4 + blen > len {
                // Truncated tail from an interrupted write; stop here.
                break;
            }
            self.offsets.push(pos);
            pos += 4 + blen;
        }
        Ok(())
    }

    pub fn height(&self) -> Option<u64> {
        if self.offsets.is_empty() {
            None
        } else {
            Some(self.offsets.len() as u64 - 1)
        }
    }

    pub fn len(&self) -> usize {
        self.offsets.len()
    }

    pub fn is_empty(&self) -> bool {
        self.offsets.is_empty()
    }

    pub fn append(&mut self, block: &Block) -> std::io::Result<()> {
        let bytes = block.encode();
        let off = self.file.seek(SeekFrom::End(0))?;
        self.file.write_all(&(bytes.len() as u32).to_le_bytes())?;
        self.file.write_all(&bytes)?;
        self.file.sync_data()?;
        self.offsets.push(off);
        Ok(())
    }

    pub fn get(&self, height: u64) -> Option<Block> {
        let off = *self.offsets.get(height as usize)?;
        let mut f = File::open(&self.path).ok()?;
        f.seek(SeekFrom::Start(off)).ok()?;
        let mut lenbuf = [0u8; 4];
        f.read_exact(&mut lenbuf).ok()?;
        let blen = u32::from_le_bytes(lenbuf) as usize;
        let mut buf = vec![0u8; blen];
        f.read_exact(&mut buf).ok()?;
        Block::decode(&buf)
    }

    /// Drop every block above `height`, for reorganisation.
    pub fn truncate_to(&mut self, height: u64) -> std::io::Result<()> {
        let keep = (height + 1) as usize;
        if keep >= self.offsets.len() {
            return Ok(());
        }
        let cut = self.offsets[keep];
        drop(&self.file);
        let f = OpenOptions::new().write(true).open(&self.path)?;
        f.set_len(cut)?;
        f.sync_all()?;
        self.file = OpenOptions::new().create(true).read(true).append(true).open(&self.path)?;
        self.offsets.truncate(keep);
        Ok(())
    }
}
