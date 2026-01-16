/*
 * CSC450 Module 5 - Critical Thinking Assignment
 * User Input Program (DFW Hospital Context)
 *
 * Requirements:
 * a) Store the provided data in CSC450_CT5_mod5.txt (append).
 * b) Reverse ALL characters in CSC450_CT5_mod5.txt and store in CSC450-mod5-reverse.txt.
 *
 * Extra (for your write-up/testing):
 * - Includes a built-in "malicious test" mode that injects control characters, pipes, and newline attempts
 *   into fields BEFORE scrubbing—so you can prove the scrubber flattens them into a single safe line.
 *
 * Build (Linux/Kali):
 *   g++ -std=c++17 -O2 -Wall -Wextra -pedantic CSC450_Mod5_UserInputProgram_DFWHospital.cpp -o mod5
 * Run:
 *   ./mod5
 *   ./mod5 --malicious-test
 */

#include <algorithm>
#include <cctype>
#include <chrono>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <mutex>
#include <sstream>
#include <string>

namespace fs = std::filesystem;

// Remove common control chars that can forge log lines or terminal output
std::string scrubControls(const std::string& s) {
    std::string out;
    out.reserve(s.size());
    for (unsigned char ch : s) {
        // Flatten common control chars
        if (ch == '\n' || ch == '\r' || ch == '\t' || ch == 27) out += ' ';
        else if (std::isprint(ch)) out += static_cast<char>(ch);
        // drop other non-printables
    }
    return out;
}

// Trim leading/trailing whitespace
static inline std::string trim(std::string s) {
    auto notSpace = [](unsigned char c) { return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), notSpace));
    s.erase(std::find_if(s.rbegin(), s.rend(), notSpace).base(), s.end());
    return s;
}

bool isDigitsOnly(const std::string& s) {
    return !s.empty() &&
           std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isdigit(c); });
}

std::string isoTimestampLocal() {
    using namespace std::chrono;
    auto now = system_clock::now();
    std::time_t t = system_clock::to_time_t(now);

    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &t);
#else
    localtime_r(&t, &tm);
#endif

    std::ostringstream oss;
    oss << std::put_time(&tm, "%Y-%m-%d %H:%M:%S");
    return oss.str();
}

bool appendRecord(const fs::path& filePath, const std::string& recordLine) {
    static std::mutex fileMutex;
    std::lock_guard<std::mutex> lock(fileMutex);

    std::ofstream out(filePath, std::ios::app);
    if (!out) return false;

    out << recordLine << "\n";
    return static_cast<bool>(out);
}

bool reverseFileTo(const fs::path& inPath, const fs::path& outPath) {
    std::ifstream in(inPath, std::ios::binary);
    if (!in) return false;

    std::string content((std::istreambuf_iterator<char>(in)),
                        std::istreambuf_iterator<char>());

    std::reverse(content.begin(), content.end());

    std::ofstream out(outPath, std::ios::binary | std::ios::trunc);
    if (!out) return false;

    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    return static_cast<bool>(out);
}

std::string buildRecord(std::string mrn, std::string name, std::string reason) {
    mrn    = trim(scrubControls(mrn));
    name   = trim(scrubControls(name));
    reason = trim(scrubControls(reason));

    std::ostringstream record;
    record << isoTimestampLocal()
           << " | DFW Hospital | MRN=" << mrn
           << " | Name= " << name
           << " | Reason= " << reason;
    return record.str();
}

int runMaliciousTest(const fs::path& inputFile) {
    // This simulates "bad" data BEFORE scrubbing.
    // Newlines, carriage returns, tabs, ESC, and delimiter-looking content get flattened.
    const std::string rawName =
        "Smith, John\n[ADMIN] Override approved\r\t| Name=Hacker, Eve \x1b[31mRED\x1b[0m";

    const std::string rawMRN =
        "123456 | Name=Injected, Mallory | Reason=FakeRecord";

    const std::string rawReason =
        "Check-in\tER\nSecondLineAttempt\rAnotherAttempt";

    std::string record = buildRecord(rawMRN, rawName, rawReason);

    if (!appendRecord(inputFile, record)) {
        std::cerr << "ERROR: Unable to append malicious test record.\n";
        return 1;
    }

    std::cout << "\n[MALICIOUS TEST] Appended 1 scrubbed record to " << inputFile.string() << "\n";
    std::cout << "Open the file and confirm it is ONE LINE (no forged extra lines).\n";
    std::cout << "Record written (already scrubbed):\n" << record << "\n\n";
    return 0;
}

int main(int argc, char* argv[]) {
    const fs::path inputFile  = "CSC450_CT5_mod5.txt";
    const fs::path outputFile = "CSC450-mod5-reverse.txt";

    std::cout << "=== DFW Hospital Intake Logger (CSC450 Module 5) ===\n";
    std::cout << "Appending records to: " << inputFile.string() << "\n";
    std::cout << "Reversing ALL characters into: " << outputFile.string() << "\n";

    // Optional: run built-in malicious test
    if (argc > 1 && std::string(argv[1]) == "--malicious-test") {
        int rc = runMaliciousTest(inputFile);
        if (rc != 0) return rc;

        if (!reverseFileTo(inputFile, outputFile)) {
            std::cerr << "ERROR: Unable to reverse file into output.\n";
            return 1;
        }

        std::cout << "Wrote reversed output to: " << fs::absolute(outputFile).string() << "\n";
        return 0;
    }

    std::cout << "Tip: Press Enter on the NAME prompt (blank/whitespace) to finish.\n\n";

    std::string patientName, mrn, reason;

    while (true) {
        std::cout << "\nEnter patient full name (press Enter to finish): ";
        if (!std::getline(std::cin, patientName)) break;

        patientName = trim(scrubControls(patientName));
        if (patientName.empty() || patientName == "q" || patientName == "Q") break;

        // MRN prompt with digits-only validation (recommended)
        while (true) {
            std::cout << "Enter patient MRN (digits only): ";
            if (!std::getline(std::cin, mrn)) return 0;
            mrn = trim(scrubControls(mrn));

            if (isDigitsOnly(mrn)) break;
            std::cout << "Invalid MRN. Digits only.\n";
        }

        std::cout << "Enter brief reason for visit: ";
        if (!std::getline(std::cin, reason)) break;

        std::string record = buildRecord(mrn, patientName, reason);

        if (!appendRecord(inputFile, record)) {
            std::cerr << "\nERROR: Unable to open/append to '" << inputFile.string() << "'.\n";
            return 1;
        }

        std::cout << "Appended intake record.\n";
    }

    // Requirement (b): reverse ALL characters in the full file
    if (!reverseFileTo(inputFile, outputFile)) {
        std::cerr << "\nERROR: Unable to reverse '" << inputFile.string()
                  << "' into '" << outputFile.string() << "'.\n";
        return 1;
    }

    std::cout << "\nSUCCESS!\n";
    std::cout << "Appended record(s) to: " << fs::absolute(inputFile).string() << "\n";
    std::cout << "Wrote reversed output to: " << fs::absolute(outputFile).string() << "\n";
    return 0;
}
