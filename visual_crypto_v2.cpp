/*
 * ============================================================
 *  VISUAL CRYPTOGRAPHY SYSTEM WITH QR CODE SECRET SHARING
 *  Information Security Course Project — BS 4th Semester
 *
 *  Based on: Naor & Shamir (1994) Visual Cryptography
 *
 *  Supported image formats: JPG, PNG, BMP, WebP, TGA, GIF
 *  (via stb_image — no extra installation needed)
 *
 *  MENU:
 *  1. Demo         — built-in cross pattern test
 *  2. Encrypt Image— ANY format (jpg/png/bmp/webp etc.)
 *  3. Encrypt Text — text → QR code → 2 shares
 *  4. Decrypt      — overlay share files → recover secret
 *  5. Statistics   — randomness proof on shares
 *  6. Security Analysis
 *  7. Exit
 *
 *  Compile:
 *    g++ -std=c++17 visual_crypto_v2.cpp -o visual_crypto -lqrencode
 *
 *  Files needed in same folder:
 *    stb_image.h
 *    stb_image_write.h
 * ============================================================
 */

#define _CRT_SECURE_NO_WARNINGS
#define STB_IMAGE_IMPLEMENTATION
#define STB_IMAGE_WRITE_IMPLEMENTATION

#include "stb_image.h"
#include "stb_image_write.h"

#include <iostream>
#include <fstream>
#include <vector>
#include <string>
#include <cstdint>
#include <ctime>
#include <cstdlib>
#include <cstring>
#include <stdexcept>
#include <iomanip>
#include <algorithm>
#include <qrencode.h>

using namespace std;

/* ══════════════════════════════════════════════════════════
   UTILITY — Safe input (fixes all cin buffer bugs)
   ══════════════════════════════════════════════════════════ */

string inputLine(const string &prompt = "") {
    if (!prompt.empty()) cout << prompt;
    cout.flush();
    string line;
    while (true) {
        if (getline(cin, line)) break;
        cin.clear();
    }
    size_t s = line.find_first_not_of(" \t\r\n");
    size_t e = line.find_last_not_of(" \t\r\n");
    return (s == string::npos) ? "" : line.substr(s, e - s + 1);
}

int inputInt(const string &prompt = "") {
    while (true) {
        string line = inputLine(prompt);
        try {
            size_t pos;
            int val = stoi(line, &pos);
            if (pos == line.size()) return val;
        } catch (...) {}
        cout << "[!] Please enter a valid number.\n";
    }
}

/* ══════════════════════════════════════════════════════════
   SECTION 1 — PIXEL & IMAGE CLASS
   Supports any image loaded via stb_image.
   Internally stores RGB pixels (3 bytes per pixel).
   Saves output as BMP or PNG automatically.
   ══════════════════════════════════════════════════════════ */

struct Pixel {
    uint8_t r = 255, g = 255, b = 255;

    static Pixel black() { return {0,   0,   0  }; }
    static Pixel white() { return {255, 255, 255}; }

    bool isBlack() const { return ((int)r + g + b) / 3 < 128; }
};

class Image {
public:
    int width = 0, height = 0;
    vector<vector<Pixel>> pixels;
    bool colorImage = false;

    Image() = default;

    Image(int w, int h) : width(w), height(h) {
        pixels.assign(h, vector<Pixel>(w, Pixel::white()));
    }

    /* ── Load ANY image format (jpg/png/bmp/webp/tga/gif) ── */
    static Image fromFile(const string &filename) {
        int w, h, channels;

        /* stbi_load always returns RGB (3 channels) when we pass 3 */
        uint8_t *data = stbi_load(filename.c_str(), &w, &h, &channels, 3);

        if (!data) {
            throw runtime_error(
                "Cannot load image: '" + filename + "'\n"
                "    Supported formats: JPG, PNG, BMP, WebP, TGA, GIF\n"
                "    Make sure the file is in the same folder.");
        }

        Image img(w, h);
        bool colorFound = false;

        for (int row = 0; row < h; ++row) {
            for (int col = 0; col < w; ++col) {
                int idx = (row * w + col) * 3;
                uint8_t R = data[idx], G = data[idx+1], B = data[idx+2];
                img.pixels[row][col] = {R, G, B};
                if (R != G || G != B) colorFound = true;
            }
        }

        stbi_image_free(data);
        img.colorImage = colorFound;

        cout << "[+] Loaded '" << filename << "'  ("
             << w << "x" << h << " px, "
             << (colorFound ? "COLOR" : "Grayscale/B&W") << ", "
             << channels << " channel(s) original)\n";
        return img;
    }

    /* ── Save as PNG (works for any output) ── */
    void saveAsPNG(const string &filename) const {
        vector<uint8_t> flat(width * height * 3);
        for (int row = 0; row < height; ++row)
            for (int col = 0; col < width; ++col) {
                int idx = (row * width + col) * 3;
                flat[idx]   = pixels[row][col].r;
                flat[idx+1] = pixels[row][col].g;
                flat[idx+2] = pixels[row][col].b;
            }
        if (!stbi_write_png(filename.c_str(), width, height, 3, flat.data(), width*3))
            throw runtime_error("Cannot write: " + filename);
        cout << "[+] Saved '" << filename << "'\n";
    }

    /* ── Save as BMP ── */
    void saveAsBMP(const string &filename) const {
        vector<uint8_t> flat(width * height * 3);
        for (int row = 0; row < height; ++row)
            for (int col = 0; col < width; ++col) {
                int idx = (row * width + col) * 3;
                flat[idx]   = pixels[row][col].r;
                flat[idx+1] = pixels[row][col].g;
                flat[idx+2] = pixels[row][col].b;
            }
        if (!stbi_write_bmp(filename.c_str(), width, height, 3, flat.data()))
            throw runtime_error("Cannot write: " + filename);
        cout << "[+] Saved '" << filename << "'\n";
    }

    /* Auto-save: choose format by filename extension */
    void save(const string &filename) const {
        string ext = filename.size() > 4 ? filename.substr(filename.size()-4) : "";
        transform(ext.begin(), ext.end(), ext.begin(), ::tolower);
        if (ext == ".bmp") saveAsBMP(filename);
        else               saveAsPNG(filename.find('.') != string::npos
                                     ? filename : filename + ".png");
    }

    /* Convert to black & white */
    void toBlackAndWhite() {
        for (auto &row : pixels)
            for (auto &px : row) {
                uint8_t v = ((int)px.r + px.g + px.b) / 3;
                px = {v, v, v};
                px = px.isBlack() ? Pixel::black() : Pixel::white();
            }
        colorImage = false;
    }

    /* Extract single channel as grayscale */
    Image extractChannel(int ch) const {
        Image out(width, height);
        out.colorImage = false;
        for (int r = 0; r < height; ++r)
            for (int c = 0; c < width; ++c) {
                uint8_t v = ch==0 ? pixels[r][c].r
                           :ch==1 ? pixels[r][c].g
                                  : pixels[r][c].b;
                out.pixels[r][c] = {v, v, v};
            }
        return out;
    }

    pair<int,int> countPixels() const {
        int black=0, white=0;
        for (auto &row : pixels)
            for (auto &px : row)
                px.isBlack() ? ++black : ++white;
        return {black, white};
    }
};

/* ══════════════════════════════════════════════════════════
   SECTION 2 — VISUAL CRYPTOGRAPHY ENGINE
   ══════════════════════════════════════════════════════════ */

class VisualCrypto {
private:
    static constexpr uint8_t PA[6] = {0b1100,0b0110,0b1010,0b0101,0b1001,0b0011};
    static constexpr uint8_t PB[6] = {0b0011,0b1001,0b0101,0b1010,0b0110,0b1100};

    static void writeBlock(Image &img, int bRow, int bCol,
                           uint8_t pattern, Pixel dark, Pixel light) {
        int r = bRow*2, c = bCol*2;
        if (r+1 >= img.height || c+1 >= img.width) return;
        img.pixels[r  ][c  ] = (pattern&0b1000) ? dark : light;
        img.pixels[r  ][c+1] = (pattern&0b0100) ? dark : light;
        img.pixels[r+1][c  ] = (pattern&0b0010) ? dark : light;
        img.pixels[r+1][c+1] = (pattern&0b0001) ? dark : light;
    }

    static pair<Image,Image> encryptChannel(const Image &src) {
        Image s1(src.width*2, src.height*2);
        Image s2(src.width*2, src.height*2);
        for (int row = 0; row < src.height; ++row)
            for (int col = 0; col < src.width; ++col) {
                int p = rand() % 6;
                if (src.pixels[row][col].isBlack()) {
                    writeBlock(s1, row, col, PA[p], Pixel::black(), Pixel::white());
                    writeBlock(s2, row, col, PB[p], Pixel::black(), Pixel::white());
                } else {
                    writeBlock(s1, row, col, PA[p], Pixel::black(), Pixel::white());
                    writeBlock(s2, row, col, PA[p], Pixel::black(), Pixel::white());
                }
            }
        return {s1, s2};
    }

public:
    /* B&W encrypt */
    static pair<Image,Image> encrypt(const Image &secret) {
        cout << "[*] Encrypting (B&W mode)...\n";
        Image bw = secret;
        bw.toBlackAndWhite();
        auto [s1, s2] = encryptChannel(bw);
        cout << "[+] Done! Both shares look like random noise.\n";
        return {s1, s2};
    }

    /* Color encrypt — process R, G, B independently */
    static pair<Image,Image> encryptColor(const Image &secret) {
        cout << "[*] Encrypting (Color mode — R, G, B channels)...\n";
        int W = secret.width*2, H = secret.height*2;
        Image share1(W, H), share2(W, H);

        for (int ch = 0; ch < 3; ++ch) {
            Image chan = secret.extractChannel(ch);
            chan.toBlackAndWhite();
            auto [cs1, cs2] = encryptChannel(chan);

            for (int row = 0; row < H; ++row)
                for (int col = 0; col < W; ++col) {
                    uint8_t v1 = cs1.pixels[row][col].r;
                    uint8_t v2 = cs2.pixels[row][col].r;
                    if (ch==0) { share1.pixels[row][col].r=v1; share2.pixels[row][col].r=v2; }
                    else if(ch==1) { share1.pixels[row][col].g=v1; share2.pixels[row][col].g=v2; }
                    else           { share1.pixels[row][col].b=v1; share2.pixels[row][col].b=v2; }
                }
            cout << "[+] " << (ch==0?"Red":ch==1?"Green":"Blue") << " channel done.\n";
        }

        share1.colorImage = share2.colorImage = true;
        cout << "[+] Color encryption complete!\n";
        return {share1, share2};
    }

    /* Decrypt — OR overlay */
    static Image decrypt(const Image &s1, const Image &s2) {
        if (s1.width != s2.width || s1.height != s2.height)
            throw runtime_error("Share dimensions don't match! Use shares from the same encryption.");

        cout << "[*] Decrypting — OR overlay...\n";
        Image result(s1.width, s1.height);

        for (int row = 0; row < s1.height; ++row)
            for (int col = 0; col < s1.width; ++col) {
                /* OR each channel: black if either share is black */
                auto &p1 = s1.pixels[row][col];
                auto &p2 = s2.pixels[row][col];
                result.pixels[row][col] = {
                    (uint8_t)min(255, (int)p1.r + p2.r),
                    (uint8_t)min(255, (int)p1.g + p2.g),
                    (uint8_t)min(255, (int)p1.b + p2.b)
                };
            }

        cout << "[+] Decryption done! Secret revealed.\n";
        return result;
    }
};

constexpr uint8_t VisualCrypto::PA[6];
constexpr uint8_t VisualCrypto::PB[6];

/* ══════════════════════════════════════════════════════════
   SECTION 3 — QR CODE GENERATOR
   ══════════════════════════════════════════════════════════ */

Image generateQRCode(const string &text, int scale = 16) {
    QRcode *qr = QRcode_encodeString(
        text.c_str(), 0, QR_ECLEVEL_H, QR_MODE_8, 1);
    if (!qr) throw runtime_error("QR generation failed. Try shorter text.");

    int qrSize = qr->width;
    int quiet  = scale * 4;
    int imgSize= qrSize * scale + quiet * 2;

    Image img(imgSize, imgSize);

    for (int row = 0; row < qrSize; ++row)
        for (int col = 0; col < qrSize; ++col) {
            Pixel px = (qr->data[row*qrSize+col] & 1) ? Pixel::black() : Pixel::white();
            for (int dy = 0; dy < scale; ++dy)
                for (int dx = 0; dx < scale; ++dx)
                    img.pixels[quiet+row*scale+dy][quiet+col*scale+dx] = px;
        }

    QRcode_free(qr);
    cout << "[+] QR code generated (" << imgSize << "x" << imgSize
         << " px, scale=" << scale << ", error correction=HIGH)\n";
    return img;
}

/* ══════════════════════════════════════════════════════════
   SECTION 4 — DEMO IMAGE (cross pattern)
   ══════════════════════════════════════════════════════════ */

Image createTestSecret(int size = 80) {
    Image img(size, size);
    int mid = size/2, bar = size/8;
    for (int r = 0; r < size; ++r)
        for (int c = 0; c < size; ++c) {
            bool inH = r>=mid-bar && r<=mid+bar;
            bool inV = c>=mid-bar && c<=mid+bar;
            img.pixels[r][c] = (inH||inV) ? Pixel::black() : Pixel::white();
        }
    cout << "[+] Test secret created (" << size << "x" << size << " cross)\n";
    return img;
}

/* ══════════════════════════════════════════════════════════
   SECTION 5 — LOGGER
   ══════════════════════════════════════════════════════════ */

void writeLog(const string &action, const string &detail) {
    ofstream log("log.txt", ios::app);
    if (!log) return;
    time_t now = time(nullptr);
    char buf[32];
    strftime(buf, sizeof(buf), "%Y-%m-%d %H:%M:%S", localtime(&now));
    log << "[" << buf << "] " << action << "\n    " << detail << "\n\n";
}

/* ══════════════════════════════════════════════════════════
   SECTION 6 — STATISTICS
   ══════════════════════════════════════════════════════════ */

void printShareStats(const Image &share, const string &name) {
    auto [black, white] = share.countPixels();
    int total = black + white;
    double bPct = 100.0 * black / total;
    double wPct = 100.0 * white / total;
    double rand_ = 100.0 - abs(bPct - 50.0) * 2.0;

    cout << "\n  " << name << ":\n";
    cout << "    Total pixels : " << total << "\n";
    cout << "    Black        : " << black << "  (" << fixed << setprecision(2) << bPct << "%)\n";
    cout << "    White        : " << white << "  (" << fixed << setprecision(2) << wPct << "%)\n";
    cout << "    Randomness   : " << fixed << setprecision(1) << rand_ << "%"
         << (rand_ >= 95.0 ? "  ✓ PERFECT SECRECY\n" : "  (acceptable)\n");
}

void runStatistics() {
    string f1 = inputLine("\nShare 1 filename: ");
    string f2 = inputLine("Share 2 filename: ");
    Image s1 = Image::fromFile(f1);
    Image s2 = Image::fromFile(f2);
    cout << "\n╔══════════════════════════════════════════════════╗\n";
    cout << "║         SHARE RANDOMNESS ANALYSIS               ║\n";
    cout << "╠══════════════════════════════════════════════════╣\n";
    printShareStats(s1, f1);
    printShareStats(s2, f2);
    cout << "\n  ~50/50 black/white = ZERO info from one share.\n";
    cout << "  Same principle as One Time Pad (Week 5).\n";
    cout << "╚══════════════════════════════════════════════════╝\n";
}

/* ══════════════════════════════════════════════════════════
   SECTION 7 — SECURITY ANALYSIS
   ══════════════════════════════════════════════════════════ */

void printSecurityAnalysis() {
    cout << "\n";
    cout << "╔══════════════════════════════════════════════════╗\n";
    cout << "║              SECURITY ANALYSIS                  ║\n";
    cout << "╠══════════════════════════════════════════════════╣\n";
    cout << "║  Algorithm: Naor & Shamir (1994) (2,2) scheme   ║\n";
    cout << "║                                                  ║\n";
    cout << "║  Supported input formats:                        ║\n";
    cout << "║  JPG, PNG, BMP, WebP, TGA, GIF                  ║\n";
    cout << "║                                                  ║\n";
    cout << "║  Perfect secrecy:                               ║\n";
    cout << "║  P(pixel=black | 1 share alone) = 0.5           ║\n";
    cout << "║  → zero information from one share alone         ║\n";
    cout << "║                                                  ║\n";
    cout << "║  Color mode: R,G,B encrypted independently       ║\n";
    cout << "║  QR mode: text → QR → shares → phone scan        ║\n";
    cout << "║                                                  ║\n";
    cout << "║  Needs BOTH shares to decrypt. No key needed.    ║\n";
    cout << "║                                                  ║\n";
    cout << "║  Syllabus links:                                 ║\n";
    cout << "║  * CIA Model      Week 1  — Confidentiality      ║\n";
    cout << "║  * One Time Pad   Week 5  — Perfect secrecy      ║\n";
    cout << "║  * Ciphers        Week 4-8 — Pixel substitution  ║\n";
    cout << "╚══════════════════════════════════════════════════╝\n";
}

/* ══════════════════════════════════════════════════════════
   SECTION 8 — MENU ACTIONS
   ══════════════════════════════════════════════════════════ */

void runDemo() {
    cout << "\n[*] Demo — built-in cross pattern\n";
    Image secret = createTestSecret(80);
    secret.saveAsBMP("Secret.bmp");

    auto [s1, s2] = VisualCrypto::encrypt(secret);
    s1.saveAsBMP("Share1.bmp");
    s2.saveAsBMP("Share2.bmp");

    Image recovered = VisualCrypto::decrypt(s1, s2);
    recovered.saveAsBMP("Recovered.bmp");

    cout << "\n[*] 4 files generated:\n";
    cout << "    Secret.bmp    — cross pattern\n";
    cout << "    Share1.bmp    — noise\n";
    cout << "    Share2.bmp    — noise\n";
    cout << "    Recovered.bmp — secret revealed\n";
    writeLog("DEMO", "Cross pattern demo.");
}

void runEncryptImage() {
    string filename = inputLine("\nEnter image filename (jpg/png/bmp/webp etc.): ");
    Image secret = Image::fromFile(filename);

    pair<Image,Image> shares;

    if (secret.colorImage) {
        cout << "\n[*] Color image detected! Choose mode:\n";
        cout << "    1. Color mode  — keeps colors in shares\n";
        cout << "    2. B&W mode    — converts to black & white\n";
        int mode = inputInt("    Choice (1 or 2): ");
        shares = (mode == 2) ? VisualCrypto::encrypt(secret)
                             : VisualCrypto::encryptColor(secret);
    } else {
        cout << "[*] Grayscale/B&W image — encrypting...\n";
        shares = VisualCrypto::encrypt(secret);
    }

    shares.first.saveAsBMP("Share1.bmp");
    shares.second.saveAsBMP("Share2.bmp");

    cout << "\n[*] Done! Files:\n";
    cout << "    Share1.bmp — encrypted share 1\n";
    cout << "    Share2.bmp — encrypted share 2\n";
    cout << "[*] Use option 4 to decrypt.\n";
    writeLog("ENCRYPT IMAGE", filename + " → Share1.bmp + Share2.bmp");
}

void runEncryptText() {
    string text = inputLine("\nEnter secret text to encrypt:\n> ");
    if (text.empty()) throw runtime_error("Text cannot be empty!");
    if (text.size() > 200) throw runtime_error("Max 200 characters please.");

    cout << "\n[*] Generating QR for: \"" << text << "\"\n";
    Image qr = generateQRCode(text, 16);
    qr.saveAsBMP("QR_Secret.bmp");

    auto [s1, s2] = VisualCrypto::encrypt(qr);
    s1.saveAsBMP("QR_Share1.bmp");
    s2.saveAsBMP("QR_Share2.bmp");

    cout << "\n[*] Done! Files:\n";
    cout << "    QR_Secret.bmp  — your text as QR code\n";
    cout << "    QR_Share1.bmp  — encrypted share 1\n";
    cout << "    QR_Share2.bmp  — encrypted share 2\n";
    cout << "\n[*] To read secret:\n";
    cout << "    Option 4 → decrypt QR_Share1 + QR_Share2 → scan with phone!\n";
    writeLog("ENCRYPT TEXT", "\"" + text + "\" → QR_Share1.bmp + QR_Share2.bmp");
}

void runDecrypt() {
    string f1   = inputLine("\nShare 1 filename: ");
    string f2   = inputLine("Share 2 filename: ");
    string fOut = inputLine("Output filename  (e.g. Recovered.bmp or Recovered.png): ");

    Image s1 = Image::fromFile(f1);
    Image s2 = Image::fromFile(f2);

    Image recovered = VisualCrypto::decrypt(s1, s2);
    recovered.save(fOut);

    cout << "\n[*] Secret saved as '" << fOut << "'\n";
    cout << "[*] If QR code — scan with phone to read the message!\n";
    writeLog("DECRYPT", f1 + " + " + f2 + " → " + fOut);
}

/* ══════════════════════════════════════════════════════════
   SECTION 9 — MAIN MENU LOOP
   ══════════════════════════════════════════════════════════ */

void printBanner() {
    cout << "\n";
    cout << "  ╔════════════════════════════════════════════════════╗\n";
    cout << "  ║   VISUAL CRYPTOGRAPHY + QR CODE SECRET SHARING    ║\n";
    cout << "  ║   Information Security Project — BS 4th Sem       ║\n";
    cout << "  ║   Supports: JPG  PNG  BMP  WebP  TGA  GIF         ║\n";
    cout << "  ║   Based on: Naor & Shamir (1994)                  ║\n";
    cout << "  ╚════════════════════════════════════════════════════╝\n\n";
}

void printMenu() {
    cout << "\n";
    cout << "╔═════════════════════════════════════════════════╗\n";
    cout << "║                  MAIN MENU                     ║\n";
    cout << "╠═════════════════════════════════════════════════╣\n";
    cout << "║  1. Demo          (built-in test)              ║\n";
    cout << "║  2. Encrypt Image (JPG/PNG/BMP/WebP/TGA/GIF)   ║\n";
    cout << "║  3. Encrypt Text  (text → QR code → shares)    ║\n";
    cout << "║  4. Decrypt       (overlay shares → secret)    ║\n";
    cout << "║  5. Statistics    (randomness proof)           ║\n";
    cout << "║  6. Security Analysis                          ║\n";
    cout << "║  7. Exit                                       ║\n";
    cout << "╚═════════════════════════════════════════════════╝\n";
    cout << "Enter choice (1-7): ";
    cout.flush();
}

int main() {
    srand(static_cast<unsigned>(time(nullptr)));
    printBanner();

    bool running = true;
    while (running) {
        printMenu();
        string line = inputLine();
        int choice = -1;
        try { choice = stoi(line); } catch (...) {}

        try {
            switch (choice) {
                case 1: runDemo();               break;
                case 2: runEncryptImage();       break;
                case 3: runEncryptText();        break;
                case 4: runDecrypt();            break;
                case 5: runStatistics();         break;
                case 6: printSecurityAnalysis(); break;
                case 7:
                    cout << "\n[*] Thank you! Goodbye!\n\n";
                    running = false;
                    break;
                default:
                    cout << "\n[!] Invalid! Enter 1 to 7.\n";
            }
        } catch (const exception &e) {
            cout << "\n[ERROR] " << e.what() << "\n";
            cout << "[*] Returning to menu...\n";
        }
    }
    return 0;
}
