#include <bits/stdc++.h>
#include <thread>
#include <chrono>
using namespace std;

// -------------------- Utility --------------------
static inline void perror_exit(const string &msg) {
    cerr << "[ERROR] " << msg << "\n";
    exit(EXIT_FAILURE);
}
static inline void info(const string &msg) { cout << "[INFO] " << msg << "\n"; }

// -------------------- Encryption Engine --------------------
class EncryptionEngine {
public:
    EncryptionEngine(const string &key) {
        if (key.empty()) perror_exit("Encryption key cannot be empty.");
        keyBytes.assign(key.begin(), key.end());
        for (size_t i = 0; i + 1 < keyBytes.size(); ++i)
            keyBytes[i] ^= (unsigned char)i;
    }

    void process(vector<char> &data, size_t startOffset = 0) const {
        size_t klen = keyBytes.size();
        for (size_t i = 0; i < data.size(); ++i)
            data[i] ^= keyBytes[(startOffset + i) % klen];
    }

    size_t getKeyLength() const { return keyBytes.size(); }

private:
    vector<unsigned char> keyBytes;
};

// -------------------- File Processor --------------------
void processFile(const string &inputPath, const string &outputPath, const EncryptionEngine &engine, size_t chunkSize) {
    ifstream fin(inputPath, ios::binary);
    if (!fin) { info("[WARN] Cannot open input file: " + inputPath); return; }

    ofstream fout(outputPath, ios::binary);
    if (!fout) { info("[WARN] Cannot open output file: " + outputPath); return; }

    vector<char> buffer(chunkSize);
    size_t idx = 0;
    while (true) {
        fin.read(buffer.data(), (streamsize)chunkSize);
        streamsize readBytes = fin.gcount();
        if (readBytes <= 0) break;
        buffer.resize((size_t)readBytes);

        engine.process(buffer, idx * engine.getKeyLength());

        fout.write(buffer.data(), (streamsize)buffer.size());
        idx++;
        buffer.resize(chunkSize);
    }

    fin.close();
    fout.close();
    info("[INFO] Finished: " + inputPath + " → " + outputPath);
}

// -------------------- Main --------------------
int main(int argc, char **argv) {
    ios::sync_with_stdio(false); cin.tie(nullptr);

    if (argc != 4) {
        cout << "Usage: " << argv[0] << " <encrypt|decrypt> <key> <file>\n";
        return 1;
    }

    string mode = argv[1];
    string key = argv[2];
    string inputFile = argv[3];
    bool encryptMode = (mode == "encrypt");

    string outputFile = inputFile + (encryptMode ? ".encrypted" : ".decrypted");
    size_t chunkSize = 4 * 1024 * 1024; // 4 MB

    EncryptionEngine engine(key);

    info("Starting " + string(encryptMode ? "ENCRYPTION" : "DECRYPTION") + " for file: " + inputFile);

    // -------------------- Member 1: Process Timing--------------------
    auto startTime = chrono::high_resolution_clock::now();

    // -------------------- Member 4: Threading --------------------
    thread t(processFile, inputFile, outputFile, ref(engine), chunkSize);
    t.join();

    auto endTime = chrono::high_resolution_clock::now();
    chrono::duration<double> elapsed = endTime - startTime;

    info("[INFO] Total processing time: " + to_string(elapsed.count()) + " seconds");
    info("[INFO] All done! Output saved to: " + outputFile);

    return 0;
}
