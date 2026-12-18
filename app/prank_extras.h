// language: C++, file: prank_extras.h, target: Windows 10/11 x64, MSVC
#pragma once
#include <string>

namespace prank_extras {
bool fire(const std::string& mode, int seconds);  // true when it handled the action
void all_stop();
}
