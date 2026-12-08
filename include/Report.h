#pragma once

#include "Statistics.h"

#include <ostream>

namespace netsniff {

enum class ExportFormat { Csv, Json };

void printPacket(std::ostream& out, const Packet& packet);
void printStats(std::ostream& out, const Snapshot& stats, const char* heading);
void printRate(std::ostream& out, const char* label, Counter total, double seconds);
void exportStats(const Snapshot& stats, const std::string& path, ExportFormat format);

} // namespace netsniff
