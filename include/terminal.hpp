#pragma once

#include <iosfwd>

namespace terminal {

enum class ColorMode { Auto, Always, Never };
enum class Style { Reset, Accent, Success, Warning, Strong, Muted, Text, Value };

// Configure before writing output or starting worker threads. Terminal
// interactivity (cursor/progress controls) depends on TTY capability and
// TERM!=dumb, independently of color_enabled() (--no-color / NO_COLOR disable
// ANSI color escapes while keeping live progress on capable terminals).
void configure(ColorMode mode = ColorMode::Auto);
bool interactive();
bool color_enabled();
const char* style(Style value);
// Machine reports bypass terminal filtering, preserving embedded CR/LF in CSV.
std::streambuf* stdout_buffer();

} // namespace terminal
