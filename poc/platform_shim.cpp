// Minimal platform shim for linking the real LocalMP.cpp into the PoC.
// Implements only what LocalMP.cpp calls from melonDS::Platform.

#include "Platform.h"

#include <chrono>
#include <cstdarg>
#include <cstdio>
#include <mutex>
#include <condition_variable>
#include <thread>

using namespace melonDS;
using namespace melonDS::Platform;

namespace melonDS::Platform
{

void Log(LogLevel, const char* fmt, ...)
{
    // keep the log quiet in the PoC; enable for debugging
#if 0
    va_list args;
    va_start(args, fmt);
    vprintf(fmt, args);
    va_end(args);
#endif
}

struct PoshSema
{
    std::mutex m;
    std::condition_variable cv;
    int count = 0;
};

Semaphore* Semaphore_Create()
{
    return (Semaphore*)new PoshSema();
}

void Semaphore_Free(Semaphore* sema)
{
    delete (PoshSema*)sema;
}

void Semaphore_Reset(Semaphore* sema)
{
    PoshSema* s = (PoshSema*)sema;
    std::lock_guard<std::mutex> lk(s->m);
    s->count = 0;
}

bool Semaphore_TryWait(Semaphore* sema, int timeout_ms)
{
    PoshSema* s = (PoshSema*)sema;
    std::unique_lock<std::mutex> lk(s->m);
    if (!s->cv.wait_for(lk, std::chrono::milliseconds(timeout_ms),
                        [&] { return s->count > 0; }))
        return false;
    s->count--;
    return true;
}

void Semaphore_Post(Semaphore* sema, int count)
{
    PoshSema* s = (PoshSema*)sema;
    {
        std::lock_guard<std::mutex> lk(s->m);
        s->count += count;
    }
    s->cv.notify_all();
}

struct PoshMutex
{
    std::mutex m;
};

Mutex* Mutex_Create()
{
    return (Mutex*)new PoshMutex();
}

void Mutex_Free(Mutex* mutex)
{
    delete (PoshMutex*)mutex;
}

void Mutex_Lock(Mutex* mutex)
{
    ((PoshMutex*)mutex)->m.lock();
}

void Mutex_Unlock(Mutex* mutex)
{
    ((PoshMutex*)mutex)->m.unlock();
}

u64 GetMSCount()
{
    static const auto start = std::chrono::steady_clock::now();
    return (u64)std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::steady_clock::now() - start)
        .count();
}

void Semaphore_Wait(Semaphore* sema)
{
    Semaphore_TryWait(sema, 1000000);
}

struct Thread
{
    std::thread t;
};
Thread* Thread_Create(std::function<void()> func)
{
    Thread* t = new Thread{std::thread(std::move(func))};
    return t;
}
void Thread_Free(Thread* thread)
{
    if (thread->t.joinable()) thread->t.detach();
    delete thread;
}
void Thread_Wait(Thread* thread)
{
    if (thread->t.joinable()) thread->t.join();
}
void Sleep(u64 usecs)
{
    std::this_thread::sleep_for(std::chrono::microseconds(usecs));
}
u64 GetUSCount()
{
    static const auto start = std::chrono::steady_clock::now();
    return (u64)std::chrono::duration_cast<std::chrono::microseconds>(
               std::chrono::steady_clock::now() - start)
        .count();
}
bool Mutex_TryLock(Mutex* mutex)
{
    return ((PoshMutex*)mutex)->m.try_lock();
}

// ---- stubs: platform services not exercised by this PoC -----------------

FileHandle* OpenFile(const std::string& path, FileMode) { return (FileHandle*)fopen(path.c_str(), "rb"); }
FileHandle* OpenLocalFile(const std::string& path, FileMode) { return (FileHandle*)fopen(path.c_str(), "rb"); }
bool CloseFile(FileHandle* f) { return fclose((FILE*)f) == 0; }
bool FileFlush(FileHandle*) { return false; }
u64 FileRead(void* data, u64 size, u64 count, FileHandle* f) { return fread(data, size, count, (FILE*)f); }
bool FileReadLine(char*, int, FileHandle*) { return false; }
void FileRewind(FileHandle* f) { rewind((FILE*)f); }
bool FileSeek(FileHandle*, s64, FileSeekOrigin) { return false; }
u64 FileWrite(const void*, u64, u64, FileHandle*) { return 0; }
u64 FileWriteFormatted(FileHandle*, const char*, ...) { return 0; }
u64 FileLength(FileHandle* f)
{
    FILE* fp = (FILE*)f;
    long cur = ftell(fp);
    fseek(fp, 0, SEEK_END);
    long len = ftell(fp);
    fseek(fp, cur, SEEK_SET);
    return (u64)len;
}
bool IsEndOfFile(FileHandle* f) { return feof((FILE*)f) != 0; }
bool FileExists(const std::string&) { return false; }
bool LocalFileExists(const std::string&) { return false; }
bool CheckFileWritable(const std::string&) { return false; }
bool CheckLocalFileWritable(const std::string&) { return false; }
u64 FilePosition(FileHandle* f) { return (u64)ftell((FILE*)f); }

void MP_Begin(void*) {}
void MP_End(void*) {}
int MP_SendPacket(u8*, int, u64, void*) { return 0; }
int MP_SendCmd(u8*, int, u64, void*) { return 0; }
int MP_SendReply(u8*, int, u64, u16, void*) { return 0; }
int MP_SendAck(u8*, int, u64, void*) { return 0; }
int MP_RecvPacket(u8*, u64*, void*) { return 0; }
int MP_RecvHostPacket(u8*, u64*, void*) { return 0; }
u16 MP_RecvReplies(u8*, u64, u16, void*) { return 0; }

int Net_SendPacket(u8*, int, void*) { return 0; }
int Net_RecvPacket(u8*, void*) { return 0; }

void Mic_Start(void*) {}
void Mic_Stop(void*) {}
int Mic_ReadInput(s16*, int, void*) { return 0; }

void Camera_Start(int, void*) {}
void Camera_Stop(int, void*) {}
void Camera_CaptureFrame(int, u32*, int, int, bool, void*) {}

bool Addon_KeyDown(KeyType, void*) { return false; }
float Addon_MotionQuery(MotionQueryType, void*) { return 0.f; }
void Addon_RumbleStart(u32, void*) {}
void Addon_RumbleStop(void*) {}

void SignalStop(StopReason, void*) {}

void WriteNDSSave(const u8*, u32, u32, u32, void*) {}
void WriteGBASave(const u8*, u32, u32, u32, void*) {}
void WriteFirmware(const Firmware&, u32, u32, void*) {}
void WriteDateTime(int, int, int, int, int, int, void*) {}

AACDecoder* AAC_Init() { return nullptr; }
void AAC_DeInit(AACDecoder*) {}
bool AAC_Configure(AACDecoder*, int, int) { return false; }
bool AAC_DecodeFrame(AACDecoder*, const void*, int, void*, int) { return false; }

}
