// language: C++, file: prank_virus.h, target: Windows 10/11 x64, MSVC
#pragma once
#include <string>

namespace prank_virus {
void dispatch(const std::string& action);  // "pv|<mode>|<secs>", "pv|chain|a:s+b:s", or "prank_virus"
void request_stop();
bool is_active();
}
