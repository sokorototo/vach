#![cfg(feature = "compression")]
#![cfg_attr(docsrs, doc(cfg(feature = "compression")))]

use std::io::{self, Read, Write};

use super::error::*;
use crate::prelude::Flags;

use brotli;
use lz4_flex as lz4;
use structured_zstd;

pub use structured_zstd::encoding::CompressionLevel;

#[derive(Debug)]
/// Exported utility compressor used by `vach`
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
pub struct Compressor<T: Read> {
	data: T,
}

impl<T: Read> Compressor<T> {
	/// Construct a new compressor over a read handle
	pub fn new(data: T) -> Compressor<T> {
		Compressor { data }
	}

	/// Pass in a compression algorithm to use, sit back and let the compressor do it's job
	pub fn compress(
		&mut self,
		algo: CompressionAlgorithm,
		output: &mut dyn Write,
	) -> InternalResult {
		match algo {
			CompressionAlgorithm::LZ4 => {
				let mut compressor = lz4::frame::FrameEncoder::new(output);
				io::copy(&mut self.data, &mut compressor)?;
				compressor.finish()?;

				Ok(())
			},
			CompressionAlgorithm::Zstd(level) => {
				let mut compressor = structured_zstd::encoding::StreamingEncoder::new(output, level);
				io::copy(&mut self.data, &mut compressor)?;
				compressor.finish()?;

				Ok(())
			},
			CompressionAlgorithm::Brotli(level) if level < 12 && level > 0 => {
				let mut compressor = brotli::CompressorReader::new(&mut self.data, 4096, level, 21u32);
				io::copy(&mut compressor, output)?;

				Ok(())
			},

			CompressionAlgorithm::Brotli(_) => Err(InternalError::OtherError(
				"Maximum Brotli compression level is 11 and minimum is 1".into(),
			)),
		}
	}

	/// Pass in a compression algorithm to use, sit back and let the decompressor do it's job. That is if the compressed data *is* compressed with the adjacent algorithm
	/// Contains the number of bytes decompressed from the source
	pub fn decompress(
		&mut self,
		algo: CompressionAlgorithm,
		output: &mut Vec<u8>,
	) -> InternalResult<usize> {
		match algo {
			CompressionAlgorithm::LZ4 => {
				let mut rdr = lz4::frame::FrameDecoder::new(&mut self.data);
				rdr.read_to_end(output).map_err(InternalError::IOError)
			},
			CompressionAlgorithm::Zstd(_) => {
				let mut rdr = structured_zstd::decoding::StreamingDecoder::new(&mut self.data);
				rdr.read_to_end(output).map_err(InternalError::IOError)
			},
			CompressionAlgorithm::Brotli(_) => {
				let mut rdr = brotli::Decompressor::new(&mut self.data, 4096);
				rdr.read_to_end(output).map_err(InternalError::IOError)
			},
		}
	}
}

/// Allows the user to specify which of three `Compression Algorithms` to use.
#[cfg_attr(docsrs, doc(cfg(feature = "compression")))]
#[derive(Clone, Copy, Debug, Default)]
pub enum CompressionAlgorithm {
	/// Use [zstd](https://crates.io/crates/structured_zstd)
	Zstd(structured_zstd::encoding::CompressionLevel),
	/// Use [LZ4](https://crates.io/crates/lz4_flex)
	#[default]
	LZ4,
	/// Use [brotli](https://crates.io/crates/brotli)
	Brotli(u32),
}

impl std::fmt::Display for CompressionAlgorithm {
	fn fmt(
		&self,
		f: &mut std::fmt::Formatter<'_>,
	) -> std::fmt::Result {
		match self {
			CompressionAlgorithm::LZ4 => write!(f, "LZ4"),
			CompressionAlgorithm::Zstd(l) => write!(f, "Zstd ({:?})", l),
			CompressionAlgorithm::Brotli(l) => write!(f, "Brotli ({})", l),
		}
	}
}

impl From<CompressionAlgorithm> for u32 {
	fn from(algo: CompressionAlgorithm) -> Self {
		match algo {
			CompressionAlgorithm::Zstd(_) => Flags::ZSTD_COMPRESSED,
			CompressionAlgorithm::LZ4 => Flags::LZ4_COMPRESSED,
			CompressionAlgorithm::Brotli(_) => Flags::BROTLI_COMPRESSED,
		}
	}
}
