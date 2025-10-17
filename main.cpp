#include <iostream>
#include <vector>
#include <bitset>
#include <cstring>
#include <iomanip>
#include <sstream>
#include <cstdint>
#include <curl/curl.h>
#include <cctype>

// SHA-256 helper functions and constants
uint32_t rotr(uint32_t x, uint32_t n) {
    return (x >> n) | (x << (32 - n));
}

uint32_t ch(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (~x & z);
}

uint32_t maj(uint32_t x, uint32_t y, uint32_t z) {
    return (x & y) ^ (x & z) ^ (y & z);
}

uint32_t big_sigma0(uint32_t x) {
    return rotr(x, 2) ^ rotr(x, 13) ^ rotr(x, 22);
}

uint32_t big_sigma1(uint32_t x) {
    return rotr(x, 6) ^ rotr(x, 11) ^ rotr(x, 25);
}

uint32_t small_sigma0(uint32_t x) {
    return rotr(x, 7) ^ rotr(x, 18) ^ (x >> 3);
}

uint32_t small_sigma1(uint32_t x) {
    return rotr(x, 17) ^ rotr(x, 19) ^ (x >> 10);
}

const uint32_t K[64] = {
    0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
    0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
    0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
    0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
    0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
    0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
    0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
    0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2
};

const uint32_t H_INIT[8] = {
    0x6a09e667,
    0xbb67ae85,
    0x3c6ef372,
    0xa54ff53a,
    0x510e527f,
    0x9b05688c,
    0x1f83d9ab,
    0x5be0cd19
};

// Convert final digest to hex string
std::string toHexString(const std::vector<uint8_t>& digest) {
    std::ostringstream ss;
    for (auto byte : digest)
        ss << std::hex << std::setw(2) << std::setfill('0') << (int)byte;
    return ss.str();
}

// Pad the input to 512-bit multiple
std::vector<uint8_t> padMessage(const std::string& input) {
    std::vector<uint8_t> padded(input.begin(), input.end());

    padded.push_back(0x80);  // Append '1' bit (10000000)

    // Pad with zeros until message is 64 bytes less 8 bytes for length (56 bytes)
    while ((padded.size() % 64) != 56)
        padded.push_back(0x00);

    uint64_t bitLength = input.size() * 8;
    for (int i = 7; i >= 0; --i)
        padded.push_back((bitLength >> (8 * i)) & 0xFF);

    return padded;
}

// Main SHA-256 function
std::vector<uint8_t> sha256(const std::string& input) {
    uint32_t h[8];
    std::memcpy(h, H_INIT, sizeof(H_INIT));

    std::vector<uint8_t> padded = padMessage(input);

    for (size_t chunk = 0; chunk < padded.size(); chunk += 64) {
        uint32_t w[64];

        // First 16 words: direct from input
        for (int i = 0; i < 16; ++i) {
            w[i] = (padded[chunk + i * 4] << 24) |
                   (padded[chunk + i * 4 + 1] << 16) |
                   (padded[chunk + i * 4 + 2] << 8) |
                   (padded[chunk + i * 4 + 3]);
        }

        // Extend remaining 48 words
        for (int i = 16; i < 64; ++i)
            w[i] = small_sigma1(w[i - 2]) + w[i - 7] + small_sigma0(w[i - 15]) + w[i - 16];

        // Initialize working variables
        uint32_t a = h[0];
        uint32_t b = h[1];
        uint32_t c = h[2];
        uint32_t d = h[3];
        uint32_t e = h[4];
        uint32_t f = h[5];
        uint32_t g = h[6];
        uint32_t h0 = h[7];

        // Compression loop
        for (int i = 0; i < 64; ++i) {
            uint32_t T1 = h0 + big_sigma1(e) + ch(e, f, g) + K[i] + w[i];
            uint32_t T2 = big_sigma0(a) + maj(a, b, c);

            h0 = g;
            g = f;
            f = e;
            e = d + T1;
            d = c;
            c = b;
            b = a;
            a = T1 + T2;
        }

        // Add the compressed chunk to current hash value
        h[0] += a;
        h[1] += b;
        h[2] += c;
        h[3] += d;
        h[4] += e;
        h[5] += f;
        h[6] += g;
        h[7] += h0;
    }

    // Convert final hash values to bytes
    std::vector<uint8_t> digest;
    for (int i = 0; i < 8; ++i) {
        digest.push_back((h[i] >> 24) & 0xFF);
        digest.push_back((h[i] >> 16) & 0xFF);
        digest.push_back((h[i] >> 8) & 0xFF);
        digest.push_back(h[i] & 0xFF);
    }

    return digest;
}

// libcurl callback for writing received data to a string
static size_t write_callback(void* contents, size_t size, size_t nmemb, void* userp) {
    size_t total = size * nmemb;
    ((std::string*)userp)->append((char*)contents, total);
    return total;
}

// Fetch HTML content from URL
std::string fetchURL(const std::string& url) {
    CURL* curl = curl_easy_init();
    std::string buffer;
    if (!curl) {
        std::cerr << "Failed to initialize curl\n";
        return "";
    }
    curl_easy_setopt(curl, CURLOPT_URL, url.c_str());
    curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, write_callback);
    curl_easy_setopt(curl, CURLOPT_WRITEDATA, &buffer);
    curl_easy_setopt(curl, CURLOPT_FOLLOWLOCATION, 1L);
    CURLcode res = curl_easy_perform(curl);
    if (res != CURLE_OK) {
        std::cerr << "curl error: " << curl_easy_strerror(res) << "\n";
        curl_easy_cleanup(curl);
        return "";
    }
    curl_easy_cleanup(curl);
    return buffer;
}

// Basic HTML tag stripper (does not handle entities)
std::string stripHTML(const std::string& html) {
    std::string text;
    bool inTag = false;
    for (char c : html) {
        if (c == '<') {
            inTag = true;
        } else if (c == '>') {
            inTag = false;
        } else if (!inTag) {
            text.push_back(c);
        }
    }

    // Collapse multiple whitespace to single space
    std::string normalized;
    bool lastSpace = false;
    for (char c : text) {
        if (std::isspace(static_cast<unsigned char>(c))) {
            if (!lastSpace) {
                normalized.push_back(' ');
                lastSpace = true;
            }
        } else {
            normalized.push_back(c);
            lastSpace = false;
        }
    }
    return normalized;
}

int main() {
    const std::string url = "https://quod.lib.umich.edu/cgi/r/rsv/rsv-idx?type=DIV1&byte=4697892";

    std::cout << "Fetching text from URL...\n";
    std::string html = fetchURL(url);

    if (html.empty()) {
        std::cerr << "Failed to fetch content from URL\n";
        return 1;
    }

    std::cout << "Stripping HTML tags and normalizing text...\n";
    std::string text = stripHTML(html);

    std::cout << "Calculating SHA-256 hash...\n";
    std::vector<uint8_t> hash = sha256(text);

    std::string hexDigest = toHexString(hash);

    std::cout << "SHA-256 Hash of Mark (text content):\n" << hexDigest << std::endl;

    return 0;
}
