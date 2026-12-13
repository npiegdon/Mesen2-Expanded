#pragma once
#include "pch.h"
#include <atomic>
#include <condition_variable>
#include <mutex>
#include <thread>

class Socket;

//Do not reorder, resize or change the meaning of any of these fields.

enum class TraceStreamRecordType : uint8_t
{
	Instr = 0,
	Frame = 1,
	Gap = 2,
	Stop = 3,
	Reset = 4
};

enum class TraceStreamResetReason : uint32_t
{
	ConsoleReset = 0,
	PowerCycle = 1,
	StateLoaded = 2,
	RomLoaded = 3
};

namespace TraceStreamFlags
{
	enum TraceStreamFlags : uint8_t
	{
		AccessMask = 0x03,
		AccessNone = 0,
		AccessRead = 1,
		AccessWrite = 2,
		AccessReadWrite = 3,
		AddrIsPrg = 0x04,
		ValueValid = 0x08,
	};
}

#pragma pack(push, 1)
struct TraceStreamHeader
{
	char Magic[8];			//"MESENTR1"
	uint16_t Version;		//1
	uint16_t RecordSize;	//16
	uint32_t HeaderSize;	//48
	uint32_t Flags;			//bit0: PRG offsets valid
	uint32_t CrcPrg;		//CRC32 of the PRG image
	uint32_t PrgSize;
	uint32_t ChrSize;		//0 when CHR RAM
	uint32_t FrameAtStart;
	uint32_t CpuType;
	uint32_t ConsoleType;
	uint32_t Reserved;		//0
};

struct TraceStreamRecord
{
	uint8_t Type;
	uint8_t Flags;
	uint16_t Pc;
	uint32_t Addr;
	uint8_t Value;
	uint8_t Op;
	uint8_t A;
	uint8_t X;
	uint8_t Y;
	uint8_t Reserved;		//0
	uint16_t Ppu;			//0xFFFF when not applicable
};
#pragma pack(pop)

static_assert(sizeof(TraceStreamHeader) == 48, "Trace stream header must be 48 bytes");
static_assert(sizeof(TraceStreamRecord) == 16, "Trace stream record must be 16 bytes");

class TraceStreamSink
{
public:
	struct Stats
	{
		uint64_t Records;
		uint64_t Frames;
		uint64_t Bytes;
		uint64_t DroppedFrames;
		uint64_t BufferedBytes;
		bool Active;
		bool Connected;
		double RecordsPerSecond;
	};

	TraceStreamSink();
	~TraceStreamSink();

	//Control-plane thread only
	bool Start(const char* host, uint16_t port, const TraceStreamHeader& header, string& error);
	void Stop();
	bool IsActive() { return _active; }

	//Emulation thread only
	void Reset(TraceStreamResetReason reason);
	void BeginFrame(uint32_t frame);
	void LogRecord(const TraceStreamRecord& rec);
	void FlushStagedFrame();

	Stats GetStats();

	static void PackHeader(uint8_t* dst, const TraceStreamHeader& header);
	static void PackRecord(uint8_t* dst, const TraceStreamRecord& rec);

private:
	//Ring size must be a power of two
	static constexpr size_t RingSize = 32 * 1024 * 1024;
	static constexpr size_t RingMask = RingSize - 1;
	static constexpr size_t ChunkSize = 64 * 1024;

	//The writer counts record types by scanning drained chunks in 16-byte steps.
	//This is only valid if every chunk starts/ends on a record boundary, which the
	//following invariants guarantee: all sequences are multiples of 16, the ring
	//mask preserves the low bits, and the wrapped copy splits on a multiple of 16.
	static_assert(sizeof(TraceStreamRecord) == 16, "Record size must stay 16 bytes");
	static_assert((RingSize % sizeof(TraceStreamRecord)) == 0, "Ring size must be a multiple of the record size");
	static_assert((ChunkSize % sizeof(TraceStreamRecord)) == 0, "Chunk size must be a multiple of the record size");

	unique_ptr<Socket> _socket;
	std::thread _writerThread;

	std::mutex _lock;
	std::condition_variable _cv;

	vector<uint8_t> _ring;
	uint64_t _writeSeq = 0;
	uint64_t _readSeq = 0;

	//Records for the frame currently being built. Committed as a whole frame.
	vector<uint8_t> _staged;
	bool _stagedFrameValid = false;
	uint32_t _stagedFrame = 0;

	bool _hasPendingGap = false;
	uint32_t _gapFirstFrame = 0;
	uint32_t _gapCount = 0;

	uint32_t _lastFrameNumber = 0;

	std::atomic<bool> _active{ false };
	std::atomic<bool> _connected{ false };
	std::atomic<bool> _stopRequested{ false };
	std::atomic<bool> _writerRunning{ false };

	//records_sent/frames_sent are counted by the writer as bytes reach the socket
	//(exact, and never decremented). _statRecordsProduced is emit-time only and
	//feeds records_per_second; it is corrected when a frame is dropped.
	uint64_t _statRecordsProduced = 0;
	uint64_t _statRecordsSent = 0;
	uint64_t _statFramesSent = 0;
	uint64_t _statBytes = 0;
	uint64_t _statDroppedFrames = 0;

	std::chrono::steady_clock::time_point _lastSampleTime;
	uint64_t _lastSampleRecords = 0;
	double _lastRecordsPerSecond = 0;

	bool _largeFrameWarningShown = false;

	void WriterThreadMain();
	bool SendAll(const uint8_t* data, size_t length, int noProgressTimeoutMs);

	uint64_t BufferedBytesLocked() { return _writeSeq - _readSeq; }
	void WriteToRingLocked(const uint8_t* data, size_t length);
	void WriteRecordLocked(const TraceStreamRecord& rec);
	void CommitStagedFrameLocked();
	void ArmGapLocked(uint32_t firstFrame);
	void DropStagedFrameLocked(bool frameTooLarge);
};
