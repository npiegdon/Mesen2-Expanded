#pragma once
#include "pch.h"
#include "Debugger/DebugTypes.h"

enum class TraceStreamResetReason : uint32_t;

struct TraceRow
{
	uint32_t ProgramCounter;
	CpuType Type;
	uint8_t ByteCode[8];
	uint8_t ByteCodeSize;
	uint32_t LogSize;
	char LogOutput[500];
};

struct TraceLoggerOptions
{
	bool Enabled;
	bool IndentCode;
	bool UseLabels;
	char Condition[1000];
	char Format[1000];
};

class ITraceLogger
{
protected:
	bool _enabled = false;
	bool _streamEnabled = false;

public:
	static uint64_t NextRowId;

	virtual int64_t GetRowId(uint32_t offset) = 0;
	virtual void GetExecutionTrace(TraceRow& row, uint32_t offset) = 0;
	virtual void Clear() = 0;
	virtual void SetOptions(TraceLoggerOptions options) = 0;

	//Binary trace stream. Only CPUs that support the stream need to override these.
	virtual bool SupportsTraceStream() { return false; }
	virtual uint32_t GetStreamFrame() { return 0; }
	virtual void SetStreamEnabled(bool enabled) { _streamEnabled = enabled; }
	virtual void MarkStreamInstructionComplete() {}
	virtual void FlushStreamPending() {}
	virtual void ResetStream(TraceStreamResetReason reason) {}

	__forceinline bool IsEnabled() { return _enabled; }
};
