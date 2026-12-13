#include "pch.h"
#include <chrono>
#include "Debugger/TraceStreamSink.h"
#include "Utilities/Socket.h"

using namespace std::chrono;

TraceStreamSink::TraceStreamSink()
{
	_lastSampleTime = steady_clock::now();
}

TraceStreamSink::~TraceStreamSink()
{
	Stop();
}

void TraceStreamSink::PackHeader(uint8_t* dst, const TraceStreamHeader& header)
{
	auto write16 = [&](int offset, uint16_t value) {
		dst[offset] = (uint8_t)(value & 0xFF);
		dst[offset + 1] = (uint8_t)(value >> 8);
	};
	auto write32 = [&](int offset, uint32_t value) {
		dst[offset] = (uint8_t)(value & 0xFF);
		dst[offset + 1] = (uint8_t)((value >> 8) & 0xFF);
		dst[offset + 2] = (uint8_t)((value >> 16) & 0xFF);
		dst[offset + 3] = (uint8_t)((value >> 24) & 0xFF);
	};

	memcpy(dst, header.Magic, 8);
	write16(8, header.Version);
	write16(10, header.RecordSize);
	write32(12, header.HeaderSize);
	write32(16, header.Flags);
	write32(20, header.CrcPrg);
	write32(24, header.PrgSize);
	write32(28, header.ChrSize);
	write32(32, header.FrameAtStart);
	write32(36, header.CpuType);
	write32(40, header.ConsoleType);
	write32(44, header.Reserved);
}

void TraceStreamSink::PackRecord(uint8_t* dst, const TraceStreamRecord& rec)
{
	dst[0] = rec.Type;
	dst[1] = rec.Flags;
	dst[2] = (uint8_t)(rec.Pc & 0xFF);
	dst[3] = (uint8_t)(rec.Pc >> 8);
	dst[4] = (uint8_t)(rec.Addr & 0xFF);
	dst[5] = (uint8_t)((rec.Addr >> 8) & 0xFF);
	dst[6] = (uint8_t)((rec.Addr >> 16) & 0xFF);
	dst[7] = (uint8_t)((rec.Addr >> 24) & 0xFF);
	dst[8] = rec.Value;
	dst[9] = rec.Op;
	dst[10] = rec.A;
	dst[11] = rec.X;
	dst[12] = rec.Y;
	dst[13] = rec.Reserved;
	dst[14] = (uint8_t)(rec.Ppu & 0xFF);
	dst[15] = (uint8_t)(rec.Ppu >> 8);
}

bool TraceStreamSink::Start(const char* host, uint16_t port, const TraceStreamHeader& header, string& error)
{
	if(_active) {
		error = "Trace stream is already active.";
		return false;
	}

	//Make sure a previous writer thread is fully gone before reusing the sink
	if(_writerThread.joinable()) {
		_stopRequested = true;
		_cv.notify_all();
		_writerThread.join();
	}

	{
		std::lock_guard<std::mutex> lock(_lock);
		_ring.resize(RingSize);
		_writeSeq = 0;
		_readSeq = 0;
		_staged.clear();
		_stagedFrameValid = false;
		_hasPendingGap = false;
		_gapFirstFrame = 0;
		_gapCount = 0;
		_lastFrameNumber = 0;
		_statRecordsProduced = 0;
		_statRecordsSent = 0;
		_statFramesSent = 0;
		_statBytes = 0;
		_statDroppedFrames = 0;
		_largeFrameWarningShown = false;
		_lastSampleTime = steady_clock::now();
		_lastSampleRecords = 0;
		_lastRecordsPerSecond = 0;
	}
	_stopRequested = false;

	_socket.reset(new Socket());
	if(_socket->ConnectionError()) {
		_socket.reset();
		error = "Failed to create socket.";
		return false;
	}

	if(!_socket->Connect(host, port)) {
		_socket.reset();
		error = string("Could not connect to ") + host + ":" + std::to_string(port) + " (is the consumer listening?)";
		return false;
	}

	uint8_t headerData[sizeof(TraceStreamHeader)];
	PackHeader(headerData, header);
	if(!SendAll(headerData, sizeof(headerData), 3000)) {
		_socket.reset();
		error = "Connected, but failed to send the stream header.";
		return false;
	}

	_connected = true;
	_active = true;
	_writerRunning = true;
	_writerThread = std::thread(&TraceStreamSink::WriterThreadMain, this);
	return true;
}

void TraceStreamSink::Stop()
{
	_active = false;

	{
		std::lock_guard<std::mutex> lock(_lock);
		if(_writerRunning) {
			//Flush the pending frame, then emit the STOP marker so the consumer knows
			//the session ended cleanly (EOF without STOP = truncated session)
			CommitStagedFrameLocked();

			TraceStreamRecord rec = {};
			rec.Type = (uint8_t)TraceStreamRecordType::Stop;
			rec.Addr = _lastFrameNumber;
			if(BufferedBytesLocked() + sizeof(TraceStreamRecord) <= RingSize) {
				WriteRecordLocked(rec);
			}
			_stopRequested = true;
		}
	}

	_cv.notify_all();

	if(_writerThread.joinable()) {
		_writerThread.join();
	}

	_connected = false;
	_socket.reset();

	{
		std::lock_guard<std::mutex> lock(_lock);
		_writeSeq = 0;
		_readSeq = 0;
		_staged.clear();
		_stagedFrameValid = false;
		_hasPendingGap = false;
		_gapCount = 0;
		_stopRequested = false;
		_writerRunning = false;
	}
}

void TraceStreamSink::Reset(TraceStreamResetReason reason)
{
	if(!_active) {
		return;
	}

	std::lock_guard<std::mutex> lock(_lock);

	//The consumer discards its entire model on RESET, so an incomplete frame
	//can safely be thrown away.
	uint64_t droppedRecords = _staged.size() / sizeof(TraceStreamRecord);
	_statRecordsProduced = _statRecordsProduced >= droppedRecords ? _statRecordsProduced - droppedRecords : 0;

	_stagedFrameValid = false;
	_staged.clear();
	_hasPendingGap = false;
	_gapCount = 0;

	TraceStreamRecord rec = {};
	rec.Type = (uint8_t)TraceStreamRecordType::Reset;
	rec.Addr = (uint32_t)reason;
	if(BufferedBytesLocked() + sizeof(TraceStreamRecord) <= RingSize) {
		WriteRecordLocked(rec);
	}
	_cv.notify_one();
}

void TraceStreamSink::FlushStagedFrame()
{
	if(!_active) {
		return;
	}

	std::lock_guard<std::mutex> lock(_lock);
	CommitStagedFrameLocked();
}

void TraceStreamSink::BeginFrame(uint32_t frame)
{
	if(!_active) {
		return;
	}

	std::lock_guard<std::mutex> lock(_lock);

	//Commit the frame that was being built before starting the new one
	CommitStagedFrameLocked();

	_stagedFrameValid = true;
	_stagedFrame = frame;
	_lastFrameNumber = frame;
}

void TraceStreamSink::LogRecord(const TraceStreamRecord& rec)
{
	if(!_active) {
		return;
	}

	std::lock_guard<std::mutex> lock(_lock);
	if(!_stagedFrameValid) {
		return;
	}

	if(_staged.size() + sizeof(TraceStreamRecord) > RingSize) {
		//A single frame is larger than the entire ring - it can never fit
		DropStagedFrameLocked(true);
		return;
	}

	size_t offset = _staged.size();
	_staged.resize(offset + sizeof(TraceStreamRecord));
	PackRecord(_staged.data() + offset, rec);

	//Count on emit (not on commit) so status polls move continuously; drop
	//accounting below subtracts these again if the frame is discarded.
	_statRecordsProduced++;
}

void TraceStreamSink::ArmGapLocked(uint32_t firstFrame)
{
	_statDroppedFrames++;

	if(!_hasPendingGap) {
		_hasPendingGap = true;
		_gapFirstFrame = firstFrame;
		_gapCount = 1;
	} else {
		_gapCount++;
	}
}

void TraceStreamSink::DropStagedFrameLocked(bool frameTooLarge)
{
	if(!_stagedFrameValid) {
		return;
	}

	if(frameTooLarge && !_largeFrameWarningShown) {
		_largeFrameWarningShown = true;
		std::cout << "Trace stream: a single frame exceeded the ring buffer size, dropping it." << std::endl;
	}

	//These records were counted on emit but will never be sent
	uint64_t droppedRecords = _staged.size() / sizeof(TraceStreamRecord);
	_statRecordsProduced = _statRecordsProduced >= droppedRecords ? _statRecordsProduced - droppedRecords : 0;

	_stagedFrameValid = false;
	_staged.clear();
	ArmGapLocked(_stagedFrame);
}

void TraceStreamSink::WriteToRingLocked(const uint8_t* data, size_t length)
{
	//All ring writes are whole records; the writer's type scan relies on this.
	assert((length % sizeof(TraceStreamRecord)) == 0);

	size_t pos = (size_t)(_writeSeq & RingMask);
	size_t firstPart = std::min(length, RingSize - pos);
	memcpy(_ring.data() + pos, data, firstPart);
	if(firstPart < length) {
		memcpy(_ring.data(), data + firstPart, length - firstPart);
	}
	_writeSeq += length;
}

void TraceStreamSink::WriteRecordLocked(const TraceStreamRecord& rec)
{
	uint8_t data[sizeof(TraceStreamRecord)];
	PackRecord(data, rec);
	WriteToRingLocked(data, sizeof(data));
}

void TraceStreamSink::CommitStagedFrameLocked()
{
	if(!_stagedFrameValid) {
		return;
	}

	const size_t recordSize = sizeof(TraceStreamRecord);

	//GAP records go immediately before the FRAME record of the frame that follows
	//the dropped one(s), one GAP per up-to-255 dropped frames.
	uint32_t gapRecordCount = _hasPendingGap ? ((_gapCount + 254) / 255) : 0;
	size_t requiredBytes = ((size_t)gapRecordCount + 1) * recordSize + _staged.size();

	if(BufferedBytesLocked() + requiredBytes > RingSize) {
		//Frame-atomic overflow: drop the entire frame rather than emitting a partial one
		DropStagedFrameLocked(false);
		return;
	}

	if(_hasPendingGap) {
		uint32_t remaining = _gapCount;
		uint32_t firstFrame = _gapFirstFrame;
		while(remaining > 0) {
			uint32_t count = std::min<uint32_t>(remaining, 255);
			TraceStreamRecord gap = {};
			gap.Type = (uint8_t)TraceStreamRecordType::Gap;
			gap.Addr = firstFrame;
			gap.Value = (uint8_t)count;
			WriteRecordLocked(gap);
			firstFrame += count;
			remaining -= count;
		}
		_hasPendingGap = false;
		_gapCount = 0;
	}

	TraceStreamRecord frame = {};
	frame.Type = (uint8_t)TraceStreamRecordType::Frame;
	frame.Addr = _stagedFrame;
	WriteRecordLocked(frame);

	WriteToRingLocked(_staged.data(), _staged.size());
	_staged.clear();
	_stagedFrameValid = false;

	_cv.notify_one();
}

TraceStreamSink::Stats TraceStreamSink::GetStats()
{
	Stats stats = {};
	stats.Active = _active;
	stats.Connected = _connected;

	std::lock_guard<std::mutex> lock(_lock);
	stats.Records = _statRecordsSent;
	stats.Frames = _statFramesSent;
	stats.Bytes = _statBytes;
	stats.DroppedFrames = _statDroppedFrames;
	//Includes the frame currently being assembled: those bytes have been produced
	//but not sent yet, so status polls show progress between frame boundaries.
	stats.BufferedBytes = BufferedBytesLocked() + _staged.size();

	auto now = steady_clock::now();
	double elapsed = duration<double>(now - _lastSampleTime).count();
	if(elapsed >= 0.1) {
		_lastRecordsPerSecond = (_statRecordsProduced - _lastSampleRecords) / elapsed;
		_lastSampleTime = now;
		_lastSampleRecords = _statRecordsProduced;
	}
	stats.RecordsPerSecond = _lastRecordsPerSecond;
	return stats;
}

bool TraceStreamSink::SendAll(const uint8_t* data, size_t length, int noProgressTimeoutMs)
{
	size_t sent = 0;
	auto lastProgress = steady_clock::now();

	while(sent < length) {
		if(_stopRequested && !_active) {
			return false;
		}

		bool wouldBlock = false;
		bool disconnected = false;
		int result = _socket->SendChunk((char*)(data + sent), (int)(length - sent), wouldBlock, disconnected);

		if(result > 0) {
			sent += (size_t)result;
			lastProgress = steady_clock::now();
		} else if(wouldBlock) {
			if(duration_cast<milliseconds>(steady_clock::now() - lastProgress).count() >= noProgressTimeoutMs) {
				return false;
			}
			std::this_thread::sleep_for(milliseconds(1));
		} else {
			//Hard error or consumer disconnected
			return false;
		}
	}

	return true;
}

void TraceStreamSink::WriterThreadMain()
{
	vector<uint8_t> chunk(ChunkSize);

	while(true) {
		size_t available = 0;
		{
			std::unique_lock<std::mutex> lock(_lock);
			if(BufferedBytesLocked() == 0) {
				if(_stopRequested) {
					break;
				}
				_cv.wait_for(lock, milliseconds(20));
				continue;
			}

			//Copy the next chunk out of the ring without consuming it - the read
			//pointer only advances once the bytes have actually been sent.
			uint64_t buffered = BufferedBytesLocked();
			available = (size_t)std::min<uint64_t>(buffered, chunk.size());
			assert((available % sizeof(TraceStreamRecord)) == 0);
			size_t pos = (size_t)(_readSeq & RingMask);
			size_t firstPart = std::min(available, RingSize - pos);
			memcpy(chunk.data(), _ring.data() + pos, firstPart);
			if(firstPart < available) {
				memcpy(chunk.data() + firstPart, _ring.data(), available - firstPart);
			}
		}

		size_t sent = 0;
		auto lastProgress = steady_clock::now();
		bool failed = false;

		while(sent < available) {
			bool wouldBlock = false;
			bool disconnected = false;
			int result = _socket->SendChunk((char*)chunk.data() + sent, (int)(available - sent), wouldBlock, disconnected);

			if(result > 0) {
				sent += (size_t)result;
				lastProgress = steady_clock::now();
			} else if(wouldBlock) {
				//Never spin on a full socket
				if(duration_cast<milliseconds>(steady_clock::now() - lastProgress).count() >= 10000) {
					failed = true;
					break;
				}
				std::this_thread::sleep_for(milliseconds(1));
			} else {
				failed = true;
				break;
			}
		}

		if(failed) {
			break;
		}

		{
			std::lock_guard<std::mutex> lock(_lock);
			_readSeq += available;
			_statBytes += available;

			//Exact "sent" accounting for the bytes that just reached the socket.
			//Chunks always start and end on a record boundary (all sizes are
			//multiples of the fixed 16-byte record size).
			for(size_t i = 0; i + sizeof(TraceStreamRecord) <= available; i += sizeof(TraceStreamRecord)) {
				uint8_t type = chunk[i];
				if(type == (uint8_t)TraceStreamRecordType::Instr) {
					_statRecordsSent++;
				} else if(type == (uint8_t)TraceStreamRecordType::Frame) {
					_statFramesSent++;
				}
			}
		}
	}

	bool wasActive = _active.exchange(false);
	_connected = false;
	_writerRunning = false;

	if(wasActive && !_stopRequested) {
		std::cout << "Trace stream: consumer disconnected, stream stopped." << std::endl;
	}
}
