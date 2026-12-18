#include "overlay/font/load-font/load-font.hpp"
#include "overlay/font/font-res.h"
#include "menu/settings/font/font.hpp"
#include "imgui.h"
#include "imgui_freetype.h"
#include <Windows.h>

#include "otc_fonts.inc"
#include "loader_ui/segue_font.h"
#include "loader_ui/ico_font.h"
static ImFont* add_mem(ImGuiIO& io, void* data, int size, float px, const ImFontConfig& cfg)
{
    if (!data || size <= 0)
        return nullptr;
    ImFontConfig c = cfg;
    c.FontDataOwnedByAtlas = false;
    c.SizePixels = px;
    return io.Fonts->AddFontFromMemoryTTF(data, size, px, &c);
}

bool load_font()
{
    ImGuiIO& io = ImGui::GetIO();
    io.Fonts->SetFontLoader(ImGuiFreeType::GetFontLoader());
    /* Never set Monochrome globally on io.Fonts->FontLoaderFlags, or smooth UI
     * fonts (Segoe UI & icons) inherit 1-bit jagged pixel rasterization. */
    io.Fonts->FontLoaderFlags = 0;
    unsigned flags = ImGuiFreeTypeLoaderFlags_Monochrome | ImGuiFreeTypeLoaderFlags_MonoHinting;
    ImFontConfig cfg{};
    cfg.FontLoaderFlags = flags;
    cfg.PixelSnapH = true;
    cfg.OversampleH = 1;
    cfg.OversampleV = 1;
    cfg.RasterizerDensity = 1.f;
    cfg.FontDataOwnedByAtlas = false;

    void* px = nullptr;
    void* flag = nullptr;
    void* tahoma = nullptr;
    void* verdana = nullptr;
    void* verdana_r = nullptr;
    int px_n = 0;
    int flag_n = 0;
    int tahoma_n = 0;
    int verdana_n = 0;
    int verdana_r_n = 0;
    px = otc_px; px_n = sizeof otc_px;
    flag = otc_flag; flag_n = sizeof otc_flag;
    tahoma = otc_tahoma; tahoma_n = sizeof otc_tahoma;
    verdana = otc_verdana_bold; verdana_n = sizeof otc_verdana_bold;
    verdana_r = otc_verdana; verdana_r_n = sizeof otc_verdana;

    if (!add_mem(io, px, px_n, 16.f, cfg))
        io.Fonts->AddFontDefault(&cfg);
    menu::dist_font = add_mem(io, px, px_n, 13.f, cfg);
    menu::brand_font = add_mem(io, px, px_n, 15.f, cfg);
    menu::flag_font = add_mem(io, flag, flag_n, 10.f, cfg);
    if (!menu::flag_font)
        menu::flag_font = menu::dist_font;

    ImFontConfig nb{};
    nb.FontLoaderFlags = flags;
    nb.PixelSnapH = true;
    nb.OversampleH = 1;
    nb.OversampleV = 1;
    nb.RasterizerDensity = 1.f;
    nb.FontDataOwnedByAtlas = false;
    menu::nick_fonts[0] = add_mem(io, tahoma, tahoma_n, 13.f, nb);
    menu::nick_fonts[1] = add_mem(io, verdana, verdana_n, 13.f, nb);
    if (!menu::nick_fonts[0])
        menu::nick_fonts[0] = menu::nick_fonts[1];
    if (!menu::nick_fonts[1])
        menu::nick_fonts[1] = menu::nick_fonts[0];
    menu::nick_font = menu::nick_fonts[0];
    menu::info_fonts[0] = menu::dist_font;
    menu::info_fonts[1] = add_mem(io, verdana_r, verdana_r_n, 13.f, nb);
    if (!menu::info_fonts[1])
        menu::info_fonts[1] = menu::info_fonts[0];
    if (!menu::info_fonts[0])
        menu::info_fonts[0] = menu::info_fonts[1];
    menu::info_font = menu::info_fonts[0];

    ImFontConfig clean{};
    clean.FontLoaderFlags = ImGuiFreeTypeLoaderFlags_LightHinting;
    clean.PixelSnapH = false;
    clean.OversampleH = 3;
    clean.OversampleV = 2;
    clean.RasterizerDensity = 1.f;
    clean.FontDataOwnedByAtlas = false;
    menu::esp_clean_font = (GetFileAttributesA("C:\\Windows\\Fonts\\seguisb.ttf") != INVALID_FILE_ATTRIBUTES)
        ? io.Fonts->AddFontFromFileTTF("C:\\Windows\\Fonts\\seguisb.ttf", 13.f, &clean)
        : nullptr;
    if (!menu::esp_clean_font)
        menu::esp_clean_font = add_mem(io, tahoma, tahoma_n, 13.f, clean);
    if (!menu::esp_clean_font)
        menu::esp_clean_font = menu::nick_font ? menu::nick_font : menu::dist_font;

    /* Evicted ("solutions") in-game menu fonts (smooth Segoe + icon glyphs). */
    menu::ui_font = add_mem(io, seguoe, (int)sizeof(seguoe), 17.f, clean);
    if (!menu::ui_font) menu::ui_font = menu::esp_clean_font;
    ImFont* evicted_brand = add_mem(io, bold_segue, (int)sizeof(bold_segue), 22.f, clean);
    if (evicted_brand) menu::brand_font = evicted_brand;
    menu::ico_font = add_mem(io, icon, (int)sizeof(icon), 18.f, clean);
    menu::ico_grande = add_mem(io, icon, (int)sizeof(icon), 28.f, clean);
    return menu::nick_font != nullptr;
}
