#pragma once

namespace ui
{
    enum class Tab
    {
        Esp,
        World,
        Chams,
        Aim,
        Movement,
        Combat,
        Style,
#if !defined(RR_INTERNAL) && !defined(RR_EXTERNAL)
        Debug
#endif
    };
}
