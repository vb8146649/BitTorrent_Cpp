#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <openssl/sha.h>
#include <arpa/inet.h> // For inet_ntop (IP formatting)
#include <sys/socket.h> // Required for sockets
#include <netinet/in.h> // Required for sockaddr_in
#include <unistd.h>     // Required for close()
#include <cstring>      // Required for memcpy/memset
#include <curl/curl.h>
#include "lib/nlohmann/json.hpp"

using json = nlohmann::json;
using namespace std;

// Ensures we read exactly 'length' bytes, looping if necessary.
void recv_exact(int sock, void* buffer, size_t length) {
    size_t received = 0;
    char* ptr = (char*)buffer;
    while (received < length) {
        ssize_t r = recv(sock, ptr + received, length - received, 0);
        if (r <= 0) {
            throw runtime_error("Connection closed or socket error during recv");
        }
        received += r;
    }
}
// We need this because the Tracker expects URL-encoded RAW bytes, not Hex.
string calculate_sha1_raw(const string& input) {
    unsigned char hash[SHA_DIGEST_LENGTH];
    SHA1(reinterpret_cast<const unsigned char*>(input.c_str()), input.length(), hash);
    return string(reinterpret_cast<char*>(hash), SHA_DIGEST_LENGTH);
}

// --- Helper: URL Encode a string ---
string url_encode(const string& value) {
    ostringstream escaped;
    escaped.fill('0');
    escaped << hex;

    for (string::const_iterator i = value.begin(); i != value.end(); ++i) {
        string::value_type c = (*i);
        // Keep alphanumeric and other safe characters
        if (isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.' || c == '~') {
            escaped << c;
        } else {
            // Encode others as %XX
            escaped << uppercase;
            escaped << '%' << setw(2) << int((unsigned char)c);
            escaped << nouppercase;
        }
    }
    return escaped.str();
}

// --- Helper: URL Decode a string ---
string url_decode(const string& value) {
    string result;
    for (size_t i = 0; i < value.length(); ++i) {
        if (value[i] == '%' && i + 2 < value.length()) {
            int hex_val;
            stringstream ss;
            ss << hex << value.substr(i + 1, 2);
            ss >> hex_val;
            result += static_cast<char>(hex_val);
            i += 2;
        } else if (value[i] == '+') {
            result += ' ';
        } else {
            result += value[i];
        }
    }
    return result;
}


// --- Helper: Write Callback for CURL ---
string hex_decode(const string& hexStr) {
    string bytes;
    for (size_t i = 0; i < hexStr.length(); i += 2) {
        string byteString = hexStr.substr(i, 2);
        char byte = (char) strtol(byteString.c_str(), NULL, 16);
        bytes.push_back(byte);
    }
    return bytes;
}

size_t WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    ((std::string*)userp)->append((char*)contents, size * nmemb);
    return size * nmemb;
}

// --- Helper: Convert Binary Hash to Hex String ---
// 1. Generic Helper: Converts bytes to Hex String
// (Added an overload to accept std::string directly for easier chaining)
string to_hex(const unsigned char* data, size_t length) {
    stringstream ss;
    ss << hex << setfill('0');
    for (size_t i = 0; i < length; ++i) {
        ss << setw(2) << (int)data[i];
    }
    return ss.str();
}

// Overload: Allows passing a string directly to to_hex
string to_hex(const string& data) {
    return to_hex(reinterpret_cast<const unsigned char*>(data.c_str()), data.length());
}

// 2. Core Logic: Returns SHA-1 as RAW BYTES
// This is the ONLY place where OpenSSL's SHA1 function is called.
string calculate_sha1_bytes(const string& input) {
    unsigned char hash[SHA_DIGEST_LENGTH]; // SHA_DIGEST_LENGTH = 20
    SHA1(reinterpret_cast<const unsigned char*>(input.c_str()), input.length(), hash);
    return string(reinterpret_cast<char*>(hash), SHA_DIGEST_LENGTH);
}

// 3. Wrapper: Returns SHA-1 as HEX STRING
// No logic here, just reuses the functions above.
string calculate_sha1(const string& input) {
    return to_hex(calculate_sha1_bytes(input));
}

// --- Helper: Calculate Byte Length of a Bencoded Element ---
// This is needed to know exactly how many bytes to copy for the hash
size_t get_element_length(const string& data, size_t index) {
    if (index >= data.length()) return 0;
    char c = data[index];
    
    if (isdigit(c)) {
        // String: "5:hello" -> length is digits + 1 (colon) + 5
        size_t colon = data.find(':', index);
        if (colon == string::npos) return 0;
        long len = atol(data.substr(index, colon - index).c_str());
        return (colon - index) + 1 + len; 
    } else if (c == 'i') {
        // Integer: "i42e" -> length is distance to 'e' + 1
        size_t end = data.find('e', index);
        if (end == string::npos) return 0;
        return (end - index) + 1;
    } else if (c == 'l' || c == 'd') {
        // List/Dict: "d...e" -> Scan internally to find the matching 'e'
        size_t start = index;
        index++; // skip start char
        while (index < data.length() && data[index] != 'e') {
            size_t len = get_element_length(data, index);
            if (len == 0) return 0; 
            index += len;
        }
        return (index + 1) - start; // include closing 'e'
    }
    return 0;
}

json decode_helper(const string& encoded_value, size_t& index) {
    if (index >= encoded_value.length()) {
        throw runtime_error("Unexpected end of string");
    }

    char c = encoded_value[index];

    if (isdigit(c)) {
        // Example: "5:hello" -> "hello"
        size_t colon_index = encoded_value.find(':', index);
        if (colon_index != string::npos) {
            string number_string = encoded_value.substr(index, colon_index - index);
            int64_t number = atoll(number_string.c_str());
            
            // Advance index past the length and the colon
            index = colon_index + 1;
            
            string str = encoded_value.substr(index, number);
            
            // Advance index past the string content
            index += number;
            
            return json(str);
        } else {
            throw runtime_error("Invalid string format: colon not found");
        }
    } else if (c == 'i') {
        // Example: "i42e" -> 42
        size_t e_index = encoded_value.find('e', index);
        if (e_index != string::npos) {
            string number_string = encoded_value.substr(index + 1, e_index - index - 1);
            int64_t number = atoll(number_string.c_str());
            
            // Advance index past the 'i', the number, and the 'e'
            index = e_index + 1;
            
            return json(number);
        } else {
            throw runtime_error("Invalid integer format: 'e' not found");
        }
    } else if (c == 'l') {
        // Example: "l5:helloi42ee" -> ["hello", 42]
        vector<json> list;
        index++; // Skip 'l'
        
        while (index < encoded_value.length() && encoded_value[index] != 'e') {
            // Recursively decode the next element
            // The helper will automatically update 'index' to the start of the next item
            list.push_back(decode_helper(encoded_value, index));
        }
        
        if (index >= encoded_value.length()) {
            throw runtime_error("Unterminated list");
        }
        
        index++; // Skip the closing 'e'
        return json(list);
    } else if( c == 'd') {
        // Example: "d3:foo3:bare" -> {"foo": "bar"}
        json obj = json::object();
        index++; // Skip 'd'
        
        while (index < encoded_value.length() && encoded_value[index] != 'e') {
            // Decode key (must be a string)
            json key_json = decode_helper(encoded_value, index);
            if (!key_json.is_string()) {
                throw runtime_error("Dictionary keys must be strings");
            }
            string key = key_json.get<string>();
            
            // Decode value
            json value = decode_helper(encoded_value, index);
            
            obj[key] = value;
        }
        
        if (index >= encoded_value.length()) {
            throw runtime_error("Unterminated dictionary");
        }
        
        index++; // Skip the closing 'e'
        return obj;

    }else {
        throw runtime_error("Unhandled encoded value at index " + to_string(index));
    }
}

json decode_bencoded_value(const string& encoded_value) {
    size_t index = 0;
    return decode_helper(encoded_value, index);
}

// --- 1. Generic Scanner: Finds a key in a dictionary and returns its RAW value ---
// Returns an empty string if not found.
string get_bencoded_value_raw(const string& data, const string& target_key) {
    size_t index = 0;
    
    // Ensure it's a dictionary
    if (index >= data.length() || data[index] != 'd') return "";
    index++; // Skip 'd'

    while (index < data.length() && data[index] != 'e') {
        // 1. Read Key
        size_t key_len = get_element_length(data, index);
        if (key_len == 0) break;
        
        string key_raw = data.substr(index, key_len);
        // Extract "info" from "4:info"
        size_t colon = key_raw.find(':');
        if (colon == string::npos) break; 
        string key_str = key_raw.substr(colon + 1);

        index += key_len; // Move past key

        // 2. Read Value
        size_t val_len = get_element_length(data, index);
        if (val_len == 0) break;

        // 3. Check Match
        if (key_str == target_key) {
            return data.substr(index, val_len);
        }

        index += val_len; // Skip value
    }
    return "";
}

struct Peer {
    string ip;
    int port;
};

vector<Peer> get_peers(const string& torrent_content) {
    json info_json = decode_bencoded_value(torrent_content);
    string tracker_url = info_json["announce"].get<string>();
    long file_length = info_json["info"]["length"];
    string info_raw = get_bencoded_value_raw(torrent_content, "info");
    string info_hash_bytes = calculate_sha1_bytes(info_raw);

    CURL* curl = curl_easy_init();
    string readBuffer;
    if (curl) {
        string query = "?info_hash=" + url_encode(info_hash_bytes) +
                       "&peer_id=00112233445566778899&port=6881&uploaded=0&downloaded=0&left=" +
                       to_string(file_length) + "&compact=1";
        curl_easy_setopt(curl, CURLOPT_URL, (tracker_url + query).c_str());
        curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
        curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
        curl_easy_perform(curl);
        curl_easy_cleanup(curl);
    }

    vector<Peer> peers;
    string peers_raw = get_bencoded_value_raw(readBuffer, "peers");
    if (!peers_raw.empty()) {
        size_t colon = peers_raw.find(':');
        if (colon != string::npos) {
            string binary = peers_raw.substr(colon + 1);
            for (size_t i = 0; i < binary.length(); i += 6) {
                if (i + 6 > binary.length()) break;
                unsigned char ip[4], port[2];
                memcpy(ip, &binary[i], 4);
                memcpy(port, &binary[i+4], 2);
                peers.push_back({
                    to_string((int)ip[0]) + "." + to_string((int)ip[1]) + "." +
                    to_string((int)ip[2]) + "." + to_string((int)ip[3]),
                    (port[0] << 8) | port[1]
                });
            }
        }
    }
    return peers;
}

int main(int argc, char* argv[]) {
    // Flush after every cout / cerr
    cout << unitbuf;
    cerr << unitbuf;

    if (argc < 2) {
        cerr << "Usage: " << argv[0] << " <command> <args>" << endl;
        return 1;
    }

    string command = argv[1];

    if (command == "decode") {
        if (argc < 3) {
            cerr << "Usage: " << argv[0] << " decode <encoded_value>" << endl;
            return 1;
        }
        // TODO: Uncomment the code below to pass the first stage
        string encoded_value = argv[2];
        json decoded_value = decode_bencoded_value(encoded_value);
        cout << decoded_value.dump() << endl;
    } else if( command == "info"){
        string filename = argv[2];
        
        // FIX 1: Open in binary mode to safely read raw bytes
        ifstream file(filename, ios::binary);
        if (!file.is_open()) {
            cerr << "Could not open file: " << filename << endl;
            return 1;
        }

        // Read the entire file into a string
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        
        try {
            json info_json = decode_bencoded_value(content);
            
            // FIX 2 & 3: Add labels and use .get<string>() to remove quotes
            cout << "Tracker URL: " << info_json["announce"].get<string>() << endl;
            cout << "Length: " << info_json["info"]["length"] << endl;
            // 1. Find the "info" key in the raw file
            string info_raw = get_bencoded_value_raw(content, "info");
        
            if (!info_raw.empty()) {
                // Hash raw bytes -> Convert to Hex -> Print
                string hash_bytes = calculate_sha1_bytes(info_raw);
                cout << "Info Hash: " << to_hex((unsigned char*)hash_bytes.c_str(), 20) << endl;
            }
            cout << "Piece Length: " << info_json["info"]["piece length"] << endl;
            cout << "Piece Hashes:"<<endl;
            string pieces = info_json["info"]["pieces"].get<string>();
            
            for (size_t i = 0; i < pieces.length(); i += 20) {
                // Slice 20 bytes
                string piece_hash = pieces.substr(i, 20);
                // Print as hex
                cout << to_hex(reinterpret_cast<const unsigned char*>(piece_hash.c_str()), 20) << endl;
            }

        } catch (const exception& e) {
            cerr << "Error parsing torrent file: " << e.what() << endl;
            return 1;
        }
    } else if (command == "peers") {
        string filename = argv[2];
        ifstream file(filename, ios::binary);
        if (!file.is_open()) return 1;
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());

        try {
            vector<Peer> peers = get_peers(content);
            for (const auto& p : peers) cout << p.ip << ":" << p.port << endl;
        } catch (const exception& e) {
            cerr << "Error: " << e.what() << endl;
            return 1;
        }
    } else if(command=="handshake"){
        if (argc < 4) {
            cerr << "Usage: " << argv[0] << " handshake <torrent_file> <peer_ip>:<peer_port>" << endl;
            return 1;
        }

        string filename = argv[2];
        string peer_address = argv[3];

        // 1. Parse IP and Port
        size_t colon_pos = peer_address.find(':');
        if (colon_pos == string::npos) return 1;
        string ip_str = peer_address.substr(0, colon_pos);
        int port = stoi(peer_address.substr(colon_pos + 1));

        // 2. Read Torrent File & Calculate Info Hash
        ifstream file(filename, ios::binary);
        if (!file.is_open()) return 1;
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());

        string info_raw = get_bencoded_value_raw(content, "info");
        string info_hash_bytes = calculate_sha1_bytes(info_raw);

        // 3. Establish TCP Connection
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        if (sock < 0) {
            perror("Socket creation failed");
            return 1;
        }

        struct sockaddr_in server_addr;
        memset(&server_addr, 0, sizeof(server_addr));
        server_addr.sin_family = AF_INET;
        server_addr.sin_port = htons(port);
        
        if (inet_pton(AF_INET, ip_str.c_str(), &server_addr.sin_addr) <= 0) {
            cerr << "Invalid address/ Address not supported" << endl;
            return 1;
        }

        if (connect(sock, (struct sockaddr *)&server_addr, sizeof(server_addr)) < 0) {
            perror("Connection Failed");
            return 1;
        }

        // 4. Construct Handshake Message
        // Total size: 1 + 19 + 8 + 20 + 20 = 68 bytes
        char handshake_msg[68];
        
        // A. Protocol String Length (19)
        handshake_msg[0] = 19;
        
        // B. Protocol String
        memcpy(&handshake_msg[1], "BitTorrent protocol", 19);
        
        // C. Reserved Bytes (8 zeros)
        memset(&handshake_msg[20], 0, 8);
        
        // D. Info Hash (20 bytes)
        memcpy(&handshake_msg[28], info_hash_bytes.c_str(), 20);
        
        // E. Peer ID (20 bytes - using our dummy ID)
        string my_peer_id = "00112233445566778899";
        memcpy(&handshake_msg[48], my_peer_id.c_str(), 20);

        // 5. Send Handshake
        send(sock, handshake_msg, 68, 0);

        // 6. Receive Handshake Response
        char buffer[68];
        // Ensure we receive the full handshake (simple blocking recv for this challenge)
        ssize_t received = recv(sock, buffer, 68, 0);
        
        if (received < 68) {
            cerr << "Error: Invalid handshake response length" << endl;
            close(sock);
            return 1;
        }

        // 7. Extract Peer ID (Last 20 bytes)
        // Offset 48 is where the Peer ID starts in the response
        unsigned char peer_id_received[20];
        memcpy(peer_id_received, &buffer[48], 20);

        cout << "Peer ID: " << to_hex(peer_id_received, 20) << endl;

        close(sock);
    }else if(command == "download_piece"){
        // usage: ./your_program.sh download_piece -o <output> <torrent> <piece_index>
        if (argc < 6) return 1;
        string output_file = argv[3];
        string torrent_file = argv[4];
        int piece_index = stoi(argv[5]);

        // 1. Setup & Discovery
        ifstream file(torrent_file, ios::binary);
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        json meta = decode_bencoded_value(content);
        long file_length = meta["info"]["length"];
        long piece_length = meta["info"]["piece length"];
        string info_hash = calculate_sha1_bytes(get_bencoded_value_raw(content, "info"));
        
        // Calculate expected piece size (last piece might be smaller)
        long current_piece_size = piece_length;
        if ((piece_index * piece_length) + piece_length > file_length) {
            current_piece_size = file_length - (piece_index * piece_length);
        }

        // Connect to first peer
        vector<Peer> peers = get_peers(content);
        if (peers.empty()) { cerr << "No peers found" << endl; return 1; }
        Peer p = peers[0];

        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(p.port);
        inet_pton(AF_INET, p.ip.c_str(), &addr.sin_addr);
        
        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            cerr << "Connection failed" << endl; return 1;
        }

        // 2. Handshake
        string handshake = string(1, 19) + "BitTorrent protocol" + string(8, 0) + info_hash + "00112233445566778899";
        send(sock, handshake.c_str(), 68, 0);
        char handshake_buf[68];
        recv_exact(sock, handshake_buf, 68);

        // 3. Handle Messages (Bitfield -> Interested -> Unchoke)
        bool unchoked = false;
        
        // Send 'Interested' (Length=1, ID=2)
        uint32_t len_interested = htonl(1);
        char msg_interested[5];
        memcpy(msg_interested, &len_interested, 4);
        msg_interested[4] = 2;
        send(sock, msg_interested, 5, 0);

        // Wait for 'Unchoke' (ID 1)
        while (!unchoked) {
            uint32_t msg_len;
            recv_exact(sock, &msg_len, 4);
            msg_len = ntohl(msg_len);

            if (msg_len == 0) continue; // Keep-alive

            char id;
            recv_exact(sock, &id, 1);

            if (id == 1) { // Unchoke
                unchoked = true;
            } else {
                // Skip payload of other messages (bitfield, have, etc.)
                if (msg_len > 1) {
                    vector<char> ignore(msg_len - 1);
                    recv_exact(sock, ignore.data(), msg_len - 1);
                }
            }
        }

        // 4. Download Blocks
        const int BLOCK_SIZE = 16 * 1024; // 16 KiB
        vector<char> piece_data(current_piece_size);
        int blocks_count = (current_piece_size + BLOCK_SIZE - 1) / BLOCK_SIZE;

        for (int i = 0; i < blocks_count; ++i) {
            int begin = i * BLOCK_SIZE;
            int length = BLOCK_SIZE;
            if (begin + length > current_piece_size) {
                length = current_piece_size - begin;
            }

            // Send Request (ID 6)
            uint32_t req_len = htonl(13);
            uint32_t req_id = 6; 
            uint32_t req_index = htonl(piece_index);
            uint32_t req_begin = htonl(begin);
            uint32_t req_length = htonl(length);

            char msg_req[17];
            memcpy(msg_req, &req_len, 4);
            msg_req[4] = 6;
            memcpy(msg_req + 5, &req_index, 4);
            memcpy(msg_req + 9, &req_begin, 4);
            memcpy(msg_req + 13, &req_length, 4);
            
            send(sock, msg_req, 17, 0);

            // Receive Piece (ID 7)
            while (true) {
                uint32_t resp_len;
                recv_exact(sock, &resp_len, 4);
                resp_len = ntohl(resp_len);

                if (resp_len == 0) continue;

                char resp_id;
                recv_exact(sock, &resp_id, 1);

                if (resp_id == 7) {
                    uint32_t idx, off;
                    recv_exact(sock, &idx, 4);
                    recv_exact(sock, &off, 4);
                    
                    // Read the actual block data
                    int block_len = resp_len - 9; // Total len - (ID + Index + Begin)
                    recv_exact(sock, piece_data.data() + ntohl(off), block_len);
                    break; 
                } else {
                    // Ignore other messages
                     if (resp_len > 1) {
                        vector<char> ignore(resp_len - 1);
                        recv_exact(sock, ignore.data(), resp_len - 1);
                    }
                }
            }
        }
        close(sock);

        // 5. Verify Hash
        string all_hashes = meta["info"]["pieces"].get<string>();
        string expected_hash = all_hashes.substr(piece_index * 20, 20);
        string actual_hash = calculate_sha1_bytes(string(piece_data.begin(), piece_data.end()));

        if (expected_hash != actual_hash) {
            cerr << "Hash mismatch for piece " << piece_index << endl;
        } else {
            cout << "Piece " << piece_index << " downloaded to " << output_file << endl;
        }

        // 6. Save to Disk
        ofstream out(output_file, ios::binary);
        out.write(piece_data.data(), piece_data.size());
        out.close();
    } else if (command == "download") {
        // usage: ./your_program.sh download -o <output> <torrent>
        if (argc < 5) return 1;
        string output_file = argv[3];
        string torrent_file = argv[4];

        // 1. Setup
        ifstream file(torrent_file, ios::binary);
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        json meta = decode_bencoded_value(content);
        long file_length = meta["info"]["length"];
        long piece_length = meta["info"]["piece length"];
        string info_hash = calculate_sha1_bytes(get_bencoded_value_raw(content, "info"));
        string all_hashes = meta["info"]["pieces"].get<string>();

        // 2. Connect
        vector<Peer> peers = get_peers(content);
        if (peers.empty()) return 1;
        Peer p = peers[0];

        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(p.port);
        inet_pton(AF_INET, p.ip.c_str(), &addr.sin_addr);
        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) return 1;

        // 3. Handshake
        string handshake = string(1, 19) + "BitTorrent protocol" + string(8, 0) + info_hash + "00112233445566778899";
        send(sock, handshake.c_str(), 68, 0);
        char handshake_buf[68];
        recv_exact(sock, handshake_buf, 68);

        // 4. Interested/Unchoke
        uint32_t len_interested = htonl(1);
        char msg_interested[5];
        memcpy(msg_interested, &len_interested, 4);
        msg_interested[4] = 2;
        send(sock, msg_interested, 5, 0);

        bool unchoked = false;
        while (!unchoked) {
            uint32_t msg_len;
            recv_exact(sock, &msg_len, 4);
            msg_len = ntohl(msg_len);
            if (msg_len == 0) continue; 
            char id;
            recv_exact(sock, &id, 1);
            if (id == 1) unchoked = true;
            else if (msg_len > 1) {
                vector<char> ignore(msg_len - 1);
                recv_exact(sock, ignore.data(), msg_len - 1);
            }
        }

        // 5. Download Loop
        ofstream out(output_file, ios::binary);
        int num_pieces = (file_length + piece_length - 1) / piece_length;

        for (int piece_index = 0; piece_index < num_pieces; ++piece_index) {
            long current_piece_size = piece_length;
            if (piece_index == num_pieces - 1) {
                current_piece_size = file_length - (piece_index * piece_length);
            }

            vector<char> piece_data(current_piece_size);
            const int BLOCK_SIZE = 16 * 1024;
            int blocks_count = (current_piece_size + BLOCK_SIZE - 1) / BLOCK_SIZE;

            for (int i = 0; i < blocks_count; ++i) {
                int begin = i * BLOCK_SIZE;
                int length = BLOCK_SIZE;
                if (begin + length > current_piece_size) length = current_piece_size - begin;

                // Send Request
                uint32_t req_len = htonl(13), req_id = 6, req_index = htonl(piece_index), req_begin = htonl(begin), req_length = htonl(length);
                char msg_req[17];
                memcpy(msg_req, &req_len, 4);
                msg_req[4] = 6;
                memcpy(msg_req + 5, &req_index, 4);
                memcpy(msg_req + 9, &req_begin, 4);
                memcpy(msg_req + 13, &req_length, 4);
                send(sock, msg_req, 17, 0);

                // Read Block
                while (true) {
                    uint32_t resp_len;
                    recv_exact(sock, &resp_len, 4);
                    resp_len = ntohl(resp_len);
                    char resp_id;
                    recv_exact(sock, &resp_id, 1);

                    if (resp_len == 0) continue;

                    if (resp_id == 7) {
                        uint32_t idx, off;
                        recv_exact(sock, &idx, 4);
                        recv_exact(sock, &off, 4);
                        recv_exact(sock, piece_data.data() + ntohl(off), resp_len - 9);
                        break;
                    } else if (resp_len > 1) {
                        vector<char> ignore(resp_len - 1);
                        recv_exact(sock, ignore.data(), resp_len - 1);
                    }
                }
            }

            // Verify Hash
            string expected_hash = all_hashes.substr(piece_index * 20, 20);
            string actual_hash = calculate_sha1_bytes(string(piece_data.begin(), piece_data.end()));
            
            if (expected_hash != actual_hash) {
                cerr << "Hash mismatch for piece " << piece_index << endl;
                close(sock);
                return 1;
            }
            
            // Append to file
            out.write(piece_data.data(), piece_data.size());
            cout << "Downloaded piece " << piece_index << endl;
        }

        out.close();
        close(sock);
        cout << "Download complete: " << output_file << endl;
    } else if (command == "magnet_parse") {
        if (argc < 3) return 1;
        string magnet_link = argv[2];

        // Ensure it is a magnet link
        string prefix = "magnet:?";
        if (magnet_link.find(prefix) != 0) {
            cerr << "Invalid magnet link format" << endl;
            return 1;
        }

        string query = magnet_link.substr(prefix.length());
        string xt, tr;

        // Split query parameters by '&'
        size_t start = 0;
        while (start < query.length()) {
            size_t end = query.find('&', start);
            if (end == string::npos) end = query.length();

            string param = query.substr(start, end - start);
            size_t equals_pos = param.find('=');
            if (equals_pos != string::npos) {
                string key = param.substr(0, equals_pos);
                string val = param.substr(equals_pos + 1);

                if (key == "xt") {
                    // Extract the hash from 'urn:btih:<hash>'
                    string prefix_xt = "urn:btih:";
                    if (val.find(prefix_xt) == 0) {
                        xt = val.substr(prefix_xt.length());
                    }
                } else if (key == "tr") {
                    // URL-Decode the tracker URL
                    tr = url_decode(val);
                }
            }
            start = end + 1;
        }

        if (!tr.empty()) {
            cout << "Tracker URL: " << tr << endl;
        }
        cout << "Info Hash: " << xt << endl;

    } else if (command == "magnet_handshake") {
        if (argc < 3) return 1;
        string magnet_link = argv[2];

        // 1. Parse Magnet Link
        string prefix = "magnet:?";
        if (magnet_link.find(prefix) != 0) return 1;

        string query = magnet_link.substr(prefix.length());
        string xt, tr;
        size_t start = 0;

        while (start < query.length()) {
            size_t end = query.find('&', start);
            if (end == string::npos) end = query.length();

            string param = query.substr(start, end - start);
            size_t equals_pos = param.find('=');
            if (equals_pos != string::npos) {
                string key = param.substr(0, equals_pos);
                string val = param.substr(equals_pos + 1);

                if (key == "xt") {
                    if (val.find("urn:btih:") == 0) xt = val.substr(9);
                } else if (key == "tr") {
                    tr = url_decode(val);
                }
            }
            start = end + 1;
        }

        // Convert hex hash string (d69f...) into 20 raw bytes
        string info_hash_bytes = hex_decode(xt);

        // 2. Fetch Peers via HTTP Tracker GET
        CURL* curl = curl_easy_init();
        string readBuffer;
        if (curl) {
            // Notice left=999: Magnet links lack file lengths, so we send a dummy value.
            string url_query = "?info_hash=" + url_encode(info_hash_bytes) +
                               "&peer_id=00112233445566778899&port=6881&uploaded=0&downloaded=0&left=999&compact=1";
            
            curl_easy_setopt(curl, CURLOPT_URL, (tr + url_query).c_str());
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
            curl_easy_perform(curl);
            curl_easy_cleanup(curl);
        }

        // Extract peers list from tracker response
        vector<Peer> peers;
        string peers_raw = get_bencoded_value_raw(readBuffer, "peers");
        if (!peers_raw.empty()) {
            size_t colon = peers_raw.find(':');
            if (colon != string::npos) {
                string binary = peers_raw.substr(colon + 1);
                for (size_t i = 0; i < binary.length(); i += 6) {
                    if (i + 6 > binary.length()) break;
                    unsigned char ip[4], port_bytes[2];
                    memcpy(ip, &binary[i], 4);
                    memcpy(port_bytes, &binary[i+4], 2);
                    
                    peers.push_back({
                        to_string((int)ip[0]) + "." + to_string((int)ip[1]) + "." +
                        to_string((int)ip[2]) + "." + to_string((int)ip[3]),
                        (port_bytes[0] << 8) | port_bytes[1]
                    });
                }
            }
        }

        if (peers.empty()) {
            cerr << "No peers found from tracker." << endl;
            return 1;
        }

        // Use the first peer
        Peer p = peers[0];

        // 3. Establish TCP Connection & Send Extension Handshake
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(p.port);
        inet_pton(AF_INET, p.ip.c_str(), &addr.sin_addr);

        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) {
            cerr << "Connection failed" << endl;
            return 1;
        }

        // Construct Handshake Message (68 Bytes)
        char handshake_msg[68];
        
        // A. Protocol String Length (1)
        handshake_msg[0] = 19;
        
        // B. Protocol String (19)
        memcpy(&handshake_msg[1], "BitTorrent protocol", 19);
        
        // C. Reserved Bytes (8)
        memset(&handshake_msg[20], 0, 8);
        
        // *** THE CRITICAL CHANGE FOR THIS STAGE ***
        // We set the 20th bit from the right to 1 to signal Extension Protocol support.
        // 20 / 8 = 2. So it's 2 full bytes from the right (byte index 5).
        // 20 % 8 = 4. So it's bit 4 of that byte (1 << 4 = 16 = 0x10).
        // Array index logic: index 20 (start) + 5 (offset) = 25.
        handshake_msg[25] = 0x10;
        
        // D. Info Hash (20)
        memcpy(&handshake_msg[28], info_hash_bytes.c_str(), 20);
        
        // E. Peer ID (20)
        string my_peer_id = "00112233445566778899";
        memcpy(&handshake_msg[48], my_peer_id.c_str(), 20);

        // Send and Receive
        send(sock, handshake_msg, 68, 0);

        char response_buf[68];
        recv_exact(sock, response_buf, 68);

        // Print received Peer ID
        cout << "Peer ID: " << to_hex((unsigned char*)response_buf + 48, 20) << endl;

        uint32_t msg_len;
        recv_exact(sock, &msg_len, 4);
        msg_len = ntohl(msg_len);
        
        if (msg_len > 0) {
            char id;
            recv_exact(sock, &id, 1); // Read message ID
            
            if (msg_len > 1) {
                // Read and ignore the rest of the payload
                vector<char> payload(msg_len - 1);
                recv_exact(sock, payload.data(), msg_len - 1);
            }
        }

        // 2. Check if the peer supports extensions (20th bit from the right is index 25, bit 0x10)
        if (response_buf[25] & 0x10) {
            // Hand-coded bencoded dictionary: {"m": {"ut_metadata": 1}}
            string ext_payload = "d1:md11:ut_metadatai1eee";
            
            // Length prefix: 1 byte (msg_id) + 1 byte (ext_msg_id) + payload length
            uint32_t ext_len = htonl(2 + ext_payload.length());
            
            // Allocate buffer: 4 (len) + 1 (id) + 1 (ext_id) + payload size
            vector<char> ext_msg(4 + 2 + ext_payload.length());
            
            // Construct the message
            memcpy(ext_msg.data(), &ext_len, 4);
            ext_msg[4] = 20; // Standard Message ID for "Extension Protocol"
            ext_msg[5] = 0;  // Extension Message ID for "Handshake"
            memcpy(ext_msg.data() + 6, ext_payload.c_str(), ext_payload.length());
            
            // Send it to the peer
            send(sock, ext_msg.data(), ext_msg.size(), 0);

            // --- NEW LOGIC: Receive Extension Handshake ---
            // We use a while loop because the peer might send other messages (like 'Have' or 'Unchoke') 
            // before or after sending their extension handshake.
            while (true) {
                uint32_t incoming_len;
                recv_exact(sock, &incoming_len, 4);
                incoming_len = ntohl(incoming_len);

                if (incoming_len == 0) continue; // Ignore Keep-Alive messages

                char msg_id;
                recv_exact(sock, &msg_id, 1);

                if (msg_id == 20) { // ID 20: Extension Protocol Message
                    char ext_id;
                    recv_exact(sock, &ext_id, 1);

                    if (ext_id == 0) { // Ext ID 0: Extension Handshake
                        size_t dict_len = incoming_len - 2; // subtract msg_id and ext_id
                        vector<char> dict_buf(dict_len);
                        recv_exact(sock, dict_buf.data(), dict_len);

                        // Parse the bencoded dictionary
                        string dict_str(dict_buf.begin(), dict_buf.end());
                        json ext_json = decode_bencoded_value(dict_str);

                        // Extract and print the ut_metadata ID
                        if (ext_json.contains("m") && ext_json["m"].contains("ut_metadata")) {
                            int peer_metadata_id = ext_json["m"]["ut_metadata"].get<int>();
                            cout << "Peer Metadata Extension ID: " << peer_metadata_id << endl;
                        }
                        
                        break; // Successfully received and processed, break the loop
                    } else {
                        // Ignore other extension messages for now
                        if (incoming_len > 2) {
                            vector<char> ignore(incoming_len - 2);
                            recv_exact(sock, ignore.data(), incoming_len - 2);
                        }
                    }
                } else {
                    // Ignore non-extension messages (like Bitfield, Have, etc.)
                    if (incoming_len > 1) {
                        vector<char> ignore(incoming_len - 1);
                        recv_exact(sock, ignore.data(), incoming_len - 1);
                    }
                }
            }
        }

        close(sock);
    } else if (command == "magnet_info") {
        if (argc < 3) return 1;
        string magnet_link = argv[2];

        // 1. Parse Magnet Link
        string prefix = "magnet:?";
        if (magnet_link.find(prefix) != 0) return 1;

        string query = magnet_link.substr(prefix.length());
        string xt, tr;
        size_t start = 0;

        while (start < query.length()) {
            size_t end = query.find('&', start);
            if (end == string::npos) end = query.length();

            string param = query.substr(start, end - start);
            size_t equals_pos = param.find('=');
            if (equals_pos != string::npos) {
                string key = param.substr(0, equals_pos);
                string val = param.substr(equals_pos + 1);

                if (key == "xt" && val.find("urn:btih:") == 0) {
                    xt = val.substr(9);
                } else if (key == "tr") {
                    tr = url_decode(val);
                }
            }
            start = end + 1;
        }

        string info_hash_bytes = hex_decode(xt);

        // 2. Fetch Peers via HTTP Tracker GET
        CURL* curl = curl_easy_init();
        string readBuffer;
        if (curl) {
            string url_query = "?info_hash=" + url_encode(info_hash_bytes) +
                               "&peer_id=00112233445566778899&port=6881&uploaded=0&downloaded=0&left=999&compact=1";
            
            curl_easy_setopt(curl, CURLOPT_URL, (tr + url_query).c_str());
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
            curl_easy_perform(curl);
            curl_easy_cleanup(curl);
        }

        vector<Peer> peers;
        string peers_raw = get_bencoded_value_raw(readBuffer, "peers");
        if (!peers_raw.empty()) {
            size_t colon = peers_raw.find(':');
            if (colon != string::npos) {
                string binary = peers_raw.substr(colon + 1);
                for (size_t i = 0; i < binary.length(); i += 6) {
                    if (i + 6 > binary.length()) break;
                    unsigned char ip[4], port_bytes[2];
                    memcpy(ip, &binary[i], 4);
                    memcpy(port_bytes, &binary[i+4], 2);
                    
                    peers.push_back({
                        to_string((int)ip[0]) + "." + to_string((int)ip[1]) + "." +
                        to_string((int)ip[2]) + "." + to_string((int)ip[3]),
                        (port_bytes[0] << 8) | port_bytes[1]
                    });
                }
            }
        }

        if (peers.empty()) return 1;

        Peer p = peers[0];

        // 3. Establish TCP Connection & Send Base Handshake
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(p.port);
        inet_pton(AF_INET, p.ip.c_str(), &addr.sin_addr);

        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) return 1;

        char handshake_msg[68];
        handshake_msg[0] = 19;
        memcpy(&handshake_msg[1], "BitTorrent protocol", 19);
        memset(&handshake_msg[20], 0, 8);
        handshake_msg[25] = 0x10; // Indicate extension support
        memcpy(&handshake_msg[28], info_hash_bytes.c_str(), 20);
        string my_peer_id = "00112233445566778899";
        memcpy(&handshake_msg[48], my_peer_id.c_str(), 20);

        send(sock, handshake_msg, 68, 0);

        char response_buf[68];
        recv_exact(sock, response_buf, 68);

        // 4. Wait for Bitfield
        uint32_t msg_len;
        recv_exact(sock, &msg_len, 4);
        msg_len = ntohl(msg_len);
        if (msg_len > 0) {
            char id;
            recv_exact(sock, &id, 1);
            if (msg_len > 1) {
                vector<char> payload(msg_len - 1);
                recv_exact(sock, payload.data(), msg_len - 1);
            }
        }

        if (response_buf[25] & 0x10) {
            // 5. Send our Extension Handshake
            string ext_payload = "d1:md11:ut_metadatai1eee";
            uint32_t ext_len = htonl(2 + ext_payload.length());
            vector<char> ext_msg(4 + 2 + ext_payload.length());
            memcpy(ext_msg.data(), &ext_len, 4);
            ext_msg[4] = 20;
            ext_msg[5] = 0;
            memcpy(ext_msg.data() + 6, ext_payload.c_str(), ext_payload.length());
            send(sock, ext_msg.data(), ext_msg.size(), 0);

            // 6. Receive Peer's Extension Handshake
            int peer_metadata_id = -1;
            while (true) {
                uint32_t incoming_len;
                recv_exact(sock, &incoming_len, 4);
                incoming_len = ntohl(incoming_len);

                if (incoming_len == 0) continue;

                char msg_id;
                recv_exact(sock, &msg_id, 1);

                if (msg_id == 20) {
                    char ext_id;
                    recv_exact(sock, &ext_id, 1);

                    if (ext_id == 0) {
                        size_t dict_len = incoming_len - 2;
                        vector<char> dict_buf(dict_len);
                        recv_exact(sock, dict_buf.data(), dict_len);

                        string dict_str(dict_buf.begin(), dict_buf.end());
                        json ext_json = decode_bencoded_value(dict_str);

                        if (ext_json.contains("m") && ext_json["m"].contains("ut_metadata")) {
                            peer_metadata_id = ext_json["m"]["ut_metadata"].get<int>();
                        }
                        break;
                    } else {
                        if (incoming_len > 2) {
                            vector<char> ignore(incoming_len - 2);
                            recv_exact(sock, ignore.data(), incoming_len - 2);
                        }
                    }
                } else {
                    if (incoming_len > 1) {
                        vector<char> ignore(incoming_len - 1);
                        recv_exact(sock, ignore.data(), incoming_len - 1);
                    }
                }
            }

            // --- 7. NEW LOGIC: Send Metadata Request Message ---
            if (peer_metadata_id != -1) {
                // bencoded dictionary for request: {"msg_type": 0, "piece": 0} -> d8:msg_typei0e5:piecei0ee
                string metadata_req_payload = "d8:msg_typei0e5:piecei0ee";
                
                // Length prefix: 1 byte (msg_id) + 1 byte (peer's ext_id) + payload length
                uint32_t req_msg_len = htonl(2 + metadata_req_payload.length());
                
                vector<char> req_msg(4 + 2 + metadata_req_payload.length());
                memcpy(req_msg.data(), &req_msg_len, 4);
                req_msg[4] = 20; // Standard message ID for Extension protocol
                req_msg[5] = (char)peer_metadata_id; // Peer's mapping for ut_metadata
                memcpy(req_msg.data() + 6, metadata_req_payload.c_str(), metadata_req_payload.length());
                
                send(sock, req_msg.data(), req_msg.size(), 0);

                // --- 8. Receive Metadata Data Message ---
                while (true) {
                    uint32_t incoming_len;
                    recv_exact(sock, &incoming_len, 4);
                    incoming_len = ntohl(incoming_len);

                    if (incoming_len == 0) continue; // Keep-alive

                    char msg_id;
                    recv_exact(sock, &msg_id, 1);

                    if (msg_id == 20) { // Extension protocol message
                        char ext_id;
                        recv_exact(sock, &ext_id, 1);

                        // 1 is the ID we assigned to ut_metadata in our extension handshake
                        if (ext_id == 1) { 
                            size_t payload_len = incoming_len - 2;
                            vector<char> payload_buf(payload_len);
                            recv_exact(sock, payload_buf.data(), payload_len);

                            string payload_str(payload_buf.begin(), payload_buf.end());

                            // Parse the bencoded dict to find the exact byte where it ends
                            size_t bencode_end_index = 0;
                            json ext_dict = decode_helper(payload_str, bencode_end_index);

                            // Check if it's a data message (msg_type: 1)
                            if (ext_dict.contains("msg_type") && ext_dict["msg_type"] == 1) {
                                // The raw metadata (the actual 'info' dictionary) starts right after the bencoded payload dictionary
                                string raw_metadata = payload_str.substr(bencode_end_index);

                                // Decode the raw metadata into JSON so we can extract length/piece info
                                json info_json = decode_bencoded_value(raw_metadata);

                                cout << "Tracker URL: " << tr << endl;
                                if (info_json.contains("length")) {
                                    cout << "Length: " << info_json["length"] << endl;
                                }
                                
                                // Calculate the SHA-1 of the raw metadata bytes to prove it matches
                                cout << "Info Hash: " << to_hex(calculate_sha1_bytes(raw_metadata)) << endl;
                                
                                cout << "Piece Length: " << info_json["piece length"] << endl;
                                cout << "Piece Hashes:" << endl;
                                
                                string pieces = info_json["pieces"].get<string>();
                                for (size_t i = 0; i < pieces.length(); i += 20) {
                                    cout << to_hex(pieces.substr(i, 20)) << endl;
                                }
                                break; // Done downloading the metadata piece!
                            }
                        } else {
                            if (incoming_len > 2) {
                                vector<char> ignore(incoming_len - 2);
                                recv_exact(sock, ignore.data(), incoming_len - 2);
                            }
                        }
                    } else {
                        // Ignore non-extension messages (Choke, Unchoke, Have, etc.)
                        if (incoming_len > 1) {
                            vector<char> ignore(incoming_len - 1);
                            recv_exact(sock, ignore.data(), incoming_len - 1);
                        }
                    }
                }
            }
        }

        close(sock);
    } else if (command == "magnet_download_piece") {
        if (argc < 6) return 1;
        string output_file = argv[3];
        string magnet_link = argv[4];
        int piece_index = stoi(argv[5]);

        // 1. Parse Magnet Link
        string prefix = "magnet:?";
        if (magnet_link.find(prefix) != 0) return 1;

        string query = magnet_link.substr(prefix.length());
        string xt, tr;
        size_t start = 0;

        while (start < query.length()) {
            size_t end = query.find('&', start);
            if (end == string::npos) end = query.length();

            string param = query.substr(start, end - start);
            size_t equals_pos = param.find('=');
            if (equals_pos != string::npos) {
                string key = param.substr(0, equals_pos);
                string val = param.substr(equals_pos + 1);

                if (key == "xt" && val.find("urn:btih:") == 0) {
                    xt = val.substr(9);
                } else if (key == "tr") {
                    tr = url_decode(val);
                }
            }
            start = end + 1;
        }

        string info_hash_bytes = hex_decode(xt);

        // 2. Fetch Peers via HTTP Tracker GET
        CURL* curl = curl_easy_init();
        string readBuffer;
        if (curl) {
            string url_query = "?info_hash=" + url_encode(info_hash_bytes) +
                               "&peer_id=00112233445566778899&port=6881&uploaded=0&downloaded=0&left=999&compact=1";
            
            curl_easy_setopt(curl, CURLOPT_URL, (tr + url_query).c_str());
            curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
            curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
            curl_easy_perform(curl);
            curl_easy_cleanup(curl);
        }

        vector<Peer> peers;
        string peers_raw = get_bencoded_value_raw(readBuffer, "peers");
        if (!peers_raw.empty()) {
            size_t colon = peers_raw.find(':');
            if (colon != string::npos) {
                string binary = peers_raw.substr(colon + 1);
                for (size_t i = 0; i < binary.length(); i += 6) {
                    if (i + 6 > binary.length()) break;
                    unsigned char ip[4], port_bytes[2];
                    memcpy(ip, &binary[i], 4);
                    memcpy(port_bytes, &binary[i+4], 2);
                    
                    peers.push_back({
                        to_string((int)ip[0]) + "." + to_string((int)ip[1]) + "." +
                        to_string((int)ip[2]) + "." + to_string((int)ip[3]),
                        (port_bytes[0] << 8) | port_bytes[1]
                    });
                }
            }
        }

        if (peers.empty()) {
            cerr << "No peers found." << endl;
            return 1;
        }

        Peer p = peers[0];

        // 3. Establish TCP Connection & Send Base Handshake
        int sock = socket(AF_INET, SOCK_STREAM, 0);
        struct sockaddr_in addr;
        addr.sin_family = AF_INET;
        addr.sin_port = htons(p.port);
        inet_pton(AF_INET, p.ip.c_str(), &addr.sin_addr);

        if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) return 1;

        char handshake_msg[68];
        handshake_msg[0] = 19;
        memcpy(&handshake_msg[1], "BitTorrent protocol", 19);
        memset(&handshake_msg[20], 0, 8);
        handshake_msg[25] = 0x10; // Indicate extension support
        memcpy(&handshake_msg[28], info_hash_bytes.c_str(), 20);
        string my_peer_id = "00112233445566778899";
        memcpy(&handshake_msg[48], my_peer_id.c_str(), 20);

        send(sock, handshake_msg, 68, 0);

        char response_buf[68];
        recv_exact(sock, response_buf, 68);

        // 4. Wait for Bitfield
        uint32_t msg_len;
        recv_exact(sock, &msg_len, 4);
        msg_len = ntohl(msg_len);
        if (msg_len > 0) {
            char id;
            recv_exact(sock, &id, 1);
            if (msg_len > 1) {
                vector<char> payload(msg_len - 1);
                recv_exact(sock, payload.data(), msg_len - 1);
            }
        }

        long file_length = 0;
        long piece_length = 0;
        string all_hashes = "";

        if (response_buf[25] & 0x10) {
            // 5. Send our Extension Handshake
            string ext_payload = "d1:md11:ut_metadatai1eee";
            uint32_t ext_len = htonl(2 + ext_payload.length());
            vector<char> ext_msg(4 + 2 + ext_payload.length());
            memcpy(ext_msg.data(), &ext_len, 4);
            ext_msg[4] = 20;
            ext_msg[5] = 0;
            memcpy(ext_msg.data() + 6, ext_payload.c_str(), ext_payload.length());
            send(sock, ext_msg.data(), ext_msg.size(), 0);

            // 6. Receive Peer's Extension Handshake
            int peer_metadata_id = -1;
            while (true) {
                uint32_t incoming_len;
                recv_exact(sock, &incoming_len, 4);
                incoming_len = ntohl(incoming_len);

                if (incoming_len == 0) continue;

                char msg_id;
                recv_exact(sock, &msg_id, 1);

                if (msg_id == 20) {
                    char ext_id;
                    recv_exact(sock, &ext_id, 1);

                    if (ext_id == 0) {
                        size_t dict_len = incoming_len - 2;
                        vector<char> dict_buf(dict_len);
                        recv_exact(sock, dict_buf.data(), dict_len);

                        string dict_str(dict_buf.begin(), dict_buf.end());
                        json ext_json = decode_bencoded_value(dict_str);

                        if (ext_json.contains("m") && ext_json["m"].contains("ut_metadata")) {
                            peer_metadata_id = ext_json["m"]["ut_metadata"].get<int>();
                        }
                        break;
                    } else {
                        if (incoming_len > 2) {
                            vector<char> ignore(incoming_len - 2);
                            recv_exact(sock, ignore.data(), incoming_len - 2);
                        }
                    }
                } else {
                    if (incoming_len > 1) {
                        vector<char> ignore(incoming_len - 1);
                        recv_exact(sock, ignore.data(), incoming_len - 1);
                    }
                }
            }

            // 7. Send Metadata Request Message
            if (peer_metadata_id != -1) {
                string metadata_req_payload = "d8:msg_typei0e5:piecei0ee";
                uint32_t req_msg_len = htonl(2 + metadata_req_payload.length());
                
                vector<char> req_msg(4 + 2 + metadata_req_payload.length());
                memcpy(req_msg.data(), &req_msg_len, 4);
                req_msg[4] = 20; 
                req_msg[5] = (char)peer_metadata_id; 
                memcpy(req_msg.data() + 6, metadata_req_payload.c_str(), metadata_req_payload.length());
                
                send(sock, req_msg.data(), req_msg.size(), 0);

                // 8. Receive Metadata Data Message
                while (true) {
                    uint32_t incoming_len;
                    recv_exact(sock, &incoming_len, 4);
                    incoming_len = ntohl(incoming_len);

                    if (incoming_len == 0) continue; // Keep-alive

                    char msg_id;
                    recv_exact(sock, &msg_id, 1);

                    if (msg_id == 20) {
                        char ext_id;
                        recv_exact(sock, &ext_id, 1);

                        if (ext_id == 1) { 
                            size_t payload_len = incoming_len - 2;
                            vector<char> payload_buf(payload_len);
                            recv_exact(sock, payload_buf.data(), payload_len);

                            string payload_str(payload_buf.begin(), payload_buf.end());
                            size_t bencode_end_index = 0;
                            json ext_dict = decode_helper(payload_str, bencode_end_index);

                            if (ext_dict.contains("msg_type") && ext_dict["msg_type"] == 1) {
                                string raw_metadata = payload_str.substr(bencode_end_index);
                                json info_json = decode_bencoded_value(raw_metadata);

                                if (info_json.contains("length")) {
                                    file_length = info_json["length"].get<long>();
                                } else if (info_json.contains("files")) {
                                    for (auto& f : info_json["files"]) {
                                        file_length += f["length"].get<long>();
                                    }
                                }
                                piece_length = info_json["piece length"].get<long>();
                                all_hashes = info_json["pieces"].get<string>();
                                break; 
                            }
                        } else {
                            if (incoming_len > 2) {
                                vector<char> ignore(incoming_len - 2);
                                recv_exact(sock, ignore.data(), incoming_len - 2);
                            }
                        }
                    } else {
                        if (incoming_len > 1) {
                            vector<char> ignore(incoming_len - 1);
                            recv_exact(sock, ignore.data(), incoming_len - 1);
                        }
                    }
                }
            }
        }

        // 9. Download the piece blocks
        long current_piece_size = piece_length;
        if ((piece_index * piece_length) + piece_length > file_length) {
            current_piece_size = file_length - (piece_index * piece_length);
        }

        // Send 'Interested'
        uint32_t len_interested = htonl(1);
        char msg_interested[5];
        memcpy(msg_interested, &len_interested, 4);
        msg_interested[4] = 2;
        send(sock, msg_interested, 5, 0);

        // Wait for 'Unchoke'
        bool unchoked = false;
        while (!unchoked) {
            uint32_t incoming_len;
            recv_exact(sock, &incoming_len, 4);
            incoming_len = ntohl(incoming_len);

            if (incoming_len == 0) continue;

            char id;
            recv_exact(sock, &id, 1);

            if (id == 1) {
                unchoked = true;
            } else {
                if (incoming_len > 1) {
                    vector<char> ignore(incoming_len - 1);
                    recv_exact(sock, ignore.data(), incoming_len - 1);
                }
            }
        }

        // Request blocks
        const int BLOCK_SIZE = 16 * 1024; // 16 KiB
        vector<char> piece_data(current_piece_size);
        int blocks_count = (current_piece_size + BLOCK_SIZE - 1) / BLOCK_SIZE;

        for (int i = 0; i < blocks_count; ++i) {
            int begin = i * BLOCK_SIZE;
            int length = BLOCK_SIZE;
            if (begin + length > current_piece_size) {
                length = current_piece_size - begin;
            }

            // Send Request (ID 6)
            uint32_t req_len = htonl(13);
            uint32_t req_index = htonl(piece_index);
            uint32_t req_begin = htonl(begin);
            uint32_t req_length = htonl(length);

            char msg_req[17];
            memcpy(msg_req, &req_len, 4);
            msg_req[4] = 6;
            memcpy(msg_req + 5, &req_index, 4);
            memcpy(msg_req + 9, &req_begin, 4);
            memcpy(msg_req + 13, &req_length, 4);
            
            send(sock, msg_req, 17, 0);

            // Receive Piece block (ID 7)
            while (true) {
                uint32_t resp_len;
                recv_exact(sock, &resp_len, 4);
                resp_len = ntohl(resp_len);

                if (resp_len == 0) continue;

                char resp_id;
                recv_exact(sock, &resp_id, 1);

                if (resp_id == 7) {
                    uint32_t idx, off;
                    recv_exact(sock, &idx, 4);
                    recv_exact(sock, &off, 4);
                    
                    int block_len = resp_len - 9;
                    recv_exact(sock, piece_data.data() + ntohl(off), block_len);
                    break; 
                } else {
                     if (resp_len > 1) {
                        vector<char> ignore(resp_len - 1);
                        recv_exact(sock, ignore.data(), resp_len - 1);
                    }
                }
            }
        }

        // 10. Verify Hash & Save
        string expected_hash = all_hashes.substr(piece_index * 20, 20);
        string actual_hash = calculate_sha1_bytes(string(piece_data.begin(), piece_data.end()));

        if (expected_hash != actual_hash) {
            cerr << "Hash mismatch for piece " << piece_index << endl;
        } else {
            cout << "Piece " << piece_index << " downloaded to " << output_file << endl;
        }

        ofstream out(output_file, ios::binary);
        out.write(piece_data.data(), piece_data.size());
        out.close();
        close(sock);

    } else {
        cerr << "unknown command: " << command << endl;
        return 1;
    }

    return 0;
}