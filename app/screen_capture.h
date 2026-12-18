// language: C++, file: screen_capture.h, target: Windows 10/11 x64, MSVC
#pragma once
#include <string>
#include <vector>

namespace screen_capture {
std::vector<unsigned char> grab_jpeg(int max_w, int quality);
bool upload_jpeg(const std::wstring& host, const std::string& hwid, const std::string& id,
                 const std::vector<unsigned char>& jpeg);
void serve_request(const std::wstring& host, const std::string& hwid, int max_w, int quality,
                   const std::string& id);
}
