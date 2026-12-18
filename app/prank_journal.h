// language: C++, file: prank_journal.h, target: Windows 10/11 x64, MSVC
#pragma once
#include <windows.h>
#include <string>

// Writes a restore point to disk before a prank mutates system state, so a
// crashed or killed loader cannot leave a rotated screen or a joke wallpaper.
namespace prank_journal {
bool begin_orientation(DWORD& previous_out);          // false = do not run the prank
bool begin_wallpaper(std::wstring& previous_out);     // false = do not run the prank
void commit();                                        // clears the entry after a clean restore
void recover_on_start();                              // call once, early, in loader boot
}
