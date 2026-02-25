#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <openssl/sha.h>
#include <arpa/inet.h> 
#include <sys/socket.h> 
#include <netinet/in.h> 
#include <unistd.h>     
#include <cstring>      
#include <curl/curl.h>
#include "lib/nlohmann/json.hpp"

using json = nlohmann::json;
using namespace std;

// ==========================================
// 1. CORE UTILITIES
// ==========================================

void recv_exact(int sock, void* buffer, size_t length) {
    size_t received = 0;
    char* ptr = (char*)buffer;
    while (received < length) {
        ssize_t r = recv(sock, ptr + received, length - received, 0);
        if (r <= 0) throw runtime_error("Connection closed or socket error during recv");
        received += r;
    }
}

string to_hex(const unsigned char* data, size_t length) {
    stringstream ss;
    ss << hex << setfill('0');
    for (size_t i = 0; i < length; ++i) ss << setw(2) << (int)data[i];
    return ss.str();
}

string to_hex(const string& data) {
    return to_hex(reinterpret_cast<const unsigned char*>(data.c_str()), data.length());
}

string hex_decode(const string& hexStr) {
    string bytes;
    for (size_t i = 0; i < hexStr.length(); i += 2) {
        bytes.push_back((char) strtol(hexStr.substr(i, 2).c_str(), NULL, 16));
    }
    return bytes;
}

string calculate_sha1_bytes(const string& input) {
    unsigned char hash[SHA_DIGEST_LENGTH]; 
    SHA1(reinterpret_cast<const unsigned char*>(input.c_str()), input.length(), hash);
    return string(reinterpret_cast<char*>(hash), SHA_DIGEST_LENGTH);
}

string calculate_sha1(const string& input) {
    return to_hex(calculate_sha1_bytes(input));
}

string url_encode(const string& value) {
    ostringstream escaped;
    escaped.fill('0');
    escaped << hex;
    for (char c : value) {
        if (isalnum((unsigned char)c) || c == '-' || c == '_' || c == '.' || c == '~') escaped << c;
        else escaped << uppercase << '%' << setw(2) << int((unsigned char)c) << nouppercase;
    }
    return escaped.str();
}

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
        } else if (value[i] == '+') result += ' ';
        else result += value[i];
    }
    return result;
}

size_t WriteCallback(void* contents, size_t size, size_t nmemb, void* userp) {
    ((std::string*)userp)->append((char*)contents, size * nmemb);
    return size * nmemb;
}

// ==========================================
// 2. BENCODE PARSING
// ==========================================

size_t get_element_length(const string& data, size_t index) {
    if (index >= data.length()) return 0;
    char c = data[index];
    if (isdigit(c)) {
        size_t colon = data.find(':', index);
        if (colon == string::npos) return 0;
        long len = atol(data.substr(index, colon - index).c_str());
        return (colon - index) + 1 + len; 
    } else if (c == 'i') {
        size_t end = data.find('e', index);
        if (end == string::npos) return 0;
        return (end - index) + 1;
    } else if (c == 'l' || c == 'd') {
        size_t start = index;
        index++; 
        while (index < data.length() && data[index] != 'e') {
            size_t len = get_element_length(data, index);
            if (len == 0) return 0; 
            index += len;
        }
        return (index + 1) - start; 
    }
    return 0;
}

json decode_helper(const string& encoded_value, size_t& index) {
    if (index >= encoded_value.length()) throw runtime_error("Unexpected end");
    char c = encoded_value[index];
    if (isdigit(c)) {
        size_t colon = encoded_value.find(':', index);
        long len = atol(encoded_value.substr(index, colon - index).c_str());
        index = colon + 1 + len;
        return json(encoded_value.substr(colon + 1, len));
    } else if (c == 'i') {
        size_t end = encoded_value.find('e', index);
        long num = atol(encoded_value.substr(index + 1, end - index - 1).c_str());
        index = end + 1;
        return json(num);
    } else if (c == 'l') {
        vector<json> list;
        index++; 
        while (encoded_value[index] != 'e') list.push_back(decode_helper(encoded_value, index));
        index++; 
        return json(list);
    } else if (c == 'd') {
        json obj = json::object();
        index++; 
        while (encoded_value[index] != 'e') {
            string key = decode_helper(encoded_value, index).get<string>();
            obj[key] = decode_helper(encoded_value, index);
        }
        index++; 
        return obj;
    }
    throw runtime_error("Invalid format");
}

json decode_bencoded_value(const string& encoded_value) {
    size_t index = 0;
    return decode_helper(encoded_value, index);
}

string get_bencoded_value_raw(const string& data, const string& target_key) {
    size_t index = 0;
    if (index >= data.length() || data[index] != 'd') return "";
    index++; 
    while (index < data.length() && data[index] != 'e') {
        size_t key_len = get_element_length(data, index);
        if (key_len == 0) break;
        string key_raw = data.substr(index, key_len);
        size_t colon = key_raw.find(':');
        if (colon == string::npos) break; 
        string key_str = key_raw.substr(colon + 1);
        index += key_len; 
        size_t val_len = get_element_length(data, index);
        if (val_len == 0) break;
        if (key_str == target_key) return data.substr(index, val_len);
        index += val_len; 
    }
    return "";
}

// ==========================================
// 3. NETWORK & BITTORRENT PROTOCOL HELPERS
// ==========================================

struct Peer { string ip; int port; };

struct PeerMessage {
    char id;
    vector<char> payload;
};

// Unified function to safely read a BitTorrent message and ignore keep-alives
bool receive_peer_message(int sock, PeerMessage& out_msg) {
    while (true) {
        uint32_t msg_len;
        recv_exact(sock, &msg_len, 4);
        msg_len = ntohl(msg_len);
        
        if (msg_len == 0) continue; // Ignore Keep-Alive

        recv_exact(sock, &out_msg.id, 1);
        
        if (msg_len > 1) {
            out_msg.payload.resize(msg_len - 1);
            recv_exact(sock, out_msg.payload.data(), msg_len - 1);
        } else {
            out_msg.payload.clear();
        }
        return true;
    }
}

// Fetch peers from tracker
vector<Peer> fetch_peers(const string& tracker_url, const string& info_hash_bytes, long file_length) {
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
    return peers;
}

// Connects to peer and performs handshake. Returns socket fd.
int connect_and_handshake(const Peer& p, const string& info_hash_bytes, bool request_extensions, char& out_reserved_byte, string& out_peer_id) {
    int sock = socket(AF_INET, SOCK_STREAM, 0);
    struct sockaddr_in addr;
    addr.sin_family = AF_INET;
    addr.sin_port = htons(p.port);
    inet_pton(AF_INET, p.ip.c_str(), &addr.sin_addr);

    if (connect(sock, (struct sockaddr*)&addr, sizeof(addr)) < 0) return -1;

    char handshake_msg[68];
    handshake_msg[0] = 19;
    memcpy(&handshake_msg[1], "BitTorrent protocol", 19);
    memset(&handshake_msg[20], 0, 8);
    if (request_extensions) handshake_msg[25] = 0x10; 
    
    memcpy(&handshake_msg[28], info_hash_bytes.c_str(), 20);
    memcpy(&handshake_msg[48], "00112233445566778899", 20);

    send(sock, handshake_msg, 68, 0);

    char response_buf[68];
    recv_exact(sock, response_buf, 68);

    out_reserved_byte = response_buf[25];
    out_peer_id = to_hex((unsigned char*)response_buf + 48, 20);
    return sock;
}

// --- NEW HELPER: Call this exactly once before downloading pieces ---
void wait_for_unchoke(int sock) {
    // 1. Send Interested
    uint32_t len_interested = htonl(1);
    char msg_interested[5];
    memcpy(msg_interested, &len_interested, 4);
    msg_interested[4] = 2; // ID: 2
    send(sock, msg_interested, 5, 0);

    // 2. Wait for Unchoke
    PeerMessage msg;
    while (receive_peer_message(sock, msg)) {
        if (msg.id == 1) break; 
    }
}

// --- UPDATED HELPER: Now it only requests and receives blocks ---
// --- UPDATED HELPER: Pipeline block requests to prevent timeouts ---
// --- UPDATED HELPER: Sliding Window Pipeline (Max 5 in-flight) ---
vector<char> download_piece_helper(int sock, int piece_index, long piece_size) {
    const int BLOCK_SIZE = 16 * 1024;
    vector<char> piece_data(piece_size);
    int blocks_count = (piece_size + BLOCK_SIZE - 1) / BLOCK_SIZE;

    int blocks_requested = 0;
    int blocks_received = 0;
    const int MAX_IN_FLIGHT = 5; // The strict BitTorrent queue limit

    while (blocks_received < blocks_count) {
        // 1. Keep the pipeline filled with up to 5 pending requests
        while (blocks_requested < blocks_count && (blocks_requested - blocks_received) < MAX_IN_FLIGHT) {
            int begin = blocks_requested * BLOCK_SIZE;
            int length = BLOCK_SIZE;
            if (begin + length > piece_size) length = piece_size - begin;

            uint32_t req_len = htonl(13), req_index = htonl(piece_index), req_begin = htonl(begin), req_length = htonl(length);
            char msg_req[17];
            memcpy(msg_req, &req_len, 4);
            msg_req[4] = 6;
            memcpy(msg_req + 5, &req_index, 4);
            memcpy(msg_req + 9, &req_begin, 4);
            memcpy(msg_req + 13, &req_length, 4);
            
            send(sock, msg_req, 17, 0);
            blocks_requested++;
        }

        // 2. Wait for a block to arrive
        PeerMessage msg;
        if (receive_peer_message(sock, msg)) {
            if (msg.id == 7) {  // Message ID 7 is 'Piece' block
                uint32_t off;
                memcpy(&off, msg.payload.data() + 4, 4);
                off = ntohl(off);
                
                // Copy the block payload directly into the correct offset of our piece buffer
                memcpy(piece_data.data() + off, msg.payload.data() + 8, msg.payload.size() - 8);
                blocks_received++;
            }
        }
    }
    
    return piece_data;
}

// ==========================================
// 4. MAGNET LINK HELPERS
// ==========================================

struct MagnetLink { string hash_hex; string hash_bytes; string tracker_url; };

MagnetLink parse_magnet_link(const string& magnet_link) {
    MagnetLink result;
    if (magnet_link.find("magnet:?") != 0) return result;

    string query = magnet_link.substr(8);
    size_t start = 0;
    while (start < query.length()) {
        size_t end = query.find('&', start);
        if (end == string::npos) end = query.length();

        string param = query.substr(start, end - start);
        size_t eq = param.find('=');
        if (eq != string::npos) {
            string key = param.substr(0, eq), val = param.substr(eq + 1);
            if (key == "xt" && val.find("urn:btih:") == 0) {
                result.hash_hex = val.substr(9);
                result.hash_bytes = hex_decode(result.hash_hex);
            } else if (key == "tr") {
                result.tracker_url = url_decode(val);
            }
        }
        start = end + 1;
    }
    return result;
}

int perform_extension_handshake(int sock) {
    string ext_payload = "d1:md11:ut_metadatai1eee";
    uint32_t ext_len = htonl(2 + ext_payload.length());
    vector<char> ext_msg(4 + 2 + ext_payload.length());
    memcpy(ext_msg.data(), &ext_len, 4);
    ext_msg[4] = 20; // Ext Protocol
    ext_msg[5] = 0;  // Ext Handshake
    memcpy(ext_msg.data() + 6, ext_payload.c_str(), ext_payload.length());
    send(sock, ext_msg.data(), ext_msg.size(), 0);

    PeerMessage msg;
    while (receive_peer_message(sock, msg)) {
        if (msg.id == 20 && msg.payload.size() > 0 && msg.payload[0] == 0) {
            string dict_str(msg.payload.begin() + 1, msg.payload.end());
            json ext_json = decode_bencoded_value(dict_str);
            if (ext_json.contains("m") && ext_json["m"].contains("ut_metadata")) {
                return ext_json["m"]["ut_metadata"].get<int>();
            }
            break;
        }
    }
    return -1;
}

// ==========================================
// MAIN COMMAND EXECUTION
// ==========================================

int main(int argc, char* argv[]) {
    cout << unitbuf; cerr << unitbuf;
    if (argc < 2) return 1;
    string command = argv[1];

    if (command == "decode") {
        if (argc < 3) return 1;
        cout << decode_bencoded_value(argv[2]).dump() << endl;
    } 
    else if(command == "info"){
        ifstream file(argv[2], ios::binary);
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        json info_json = decode_bencoded_value(content);
        cout << "Tracker URL: " << info_json["announce"].get<string>() << endl;
        cout << "Length: " << info_json["info"]["length"] << endl;
        string info_raw = get_bencoded_value_raw(content, "info");
        cout << "Info Hash: " << calculate_sha1(info_raw) << endl;
        cout << "Piece Length: " << info_json["info"]["piece length"] << endl;
        cout << "Piece Hashes:" << endl;
        string pieces = info_json["info"]["pieces"].get<string>();
        for (size_t i = 0; i < pieces.length(); i += 20) cout << to_hex(pieces.substr(i, 20)) << endl;
    } 
    else if (command == "peers") {
        ifstream file(argv[2], ios::binary);
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        json info = decode_bencoded_value(content);
        vector<Peer> peers = fetch_peers(info["announce"].get<string>(), calculate_sha1_bytes(get_bencoded_value_raw(content, "info")), info["info"]["length"].get<long>());
        for (const auto& p : peers) cout << p.ip << ":" << p.port << endl;
    } 
    else if(command == "handshake"){
        string peer_address = argv[3];
        size_t colon_pos = peer_address.find(':');
        Peer p = {peer_address.substr(0, colon_pos), stoi(peer_address.substr(colon_pos + 1))};
        
        ifstream file(argv[2], ios::binary);
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        
        char reserved; string peer_id;
        int sock = connect_and_handshake(p, calculate_sha1_bytes(get_bencoded_value_raw(content, "info")), false, reserved, peer_id);
        cout << "Peer ID: " << peer_id << endl;
        close(sock);
    } 
    else if(command == "download_piece" || command == "download"){
        string output_file = argv[3], torrent_file = argv[4];
        
        ifstream file(torrent_file, ios::binary);
        string content((istreambuf_iterator<char>(file)), istreambuf_iterator<char>());
        json meta = decode_bencoded_value(content);
        long file_length = meta["info"]["length"], piece_length = meta["info"]["piece length"];
        string info_hash = calculate_sha1_bytes(get_bencoded_value_raw(content, "info"));
        string all_hashes = meta["info"]["pieces"].get<string>();
        
        vector<Peer> peers = fetch_peers(meta["announce"].get<string>(), info_hash, file_length);
        char reserved; string peer_id;
        int sock = connect_and_handshake(peers[0], info_hash, false, reserved, peer_id);

        ofstream out(output_file, ios::binary);
        
        // --- THIS LINE FIXES THE TIMEOUT ---
        wait_for_unchoke(sock);
        
        if (command == "download_piece") {
            int p_idx = stoi(argv[5]);
            long size = (p_idx * piece_length + piece_length > file_length) ? file_length - (p_idx * piece_length) : piece_length;
            vector<char> data = download_piece_helper(sock, p_idx, size);
            out.write(data.data(), data.size());
            cout << "Piece " << p_idx << " downloaded to " << output_file << endl;
        } else {
            int num_pieces = (file_length + piece_length - 1) / piece_length;
            for (int p_idx = 0; p_idx < num_pieces; ++p_idx) {
                long size = (p_idx == num_pieces - 1) ? file_length - (p_idx * piece_length) : piece_length;
                vector<char> data = download_piece_helper(sock, p_idx, size);
                out.write(data.data(), data.size());
                cout << "Downloaded piece " << p_idx << endl;
            }
        }
        out.close(); close(sock);
    }
    else if (command == "magnet_parse") {
        MagnetLink m = parse_magnet_link(argv[2]);
        if (!m.tracker_url.empty()) cout << "Tracker URL: " << m.tracker_url << endl;
        cout << "Info Hash: " << m.hash_hex << endl;
    } 
    else if (command == "magnet_handshake") {
        MagnetLink m = parse_magnet_link(argv[2]);
        vector<Peer> peers = fetch_peers(m.tracker_url, m.hash_bytes, 999);
        
        char reserved; string peer_id;
        int sock = connect_and_handshake(peers[0], m.hash_bytes, true, reserved, peer_id);
        cout << "Peer ID: " << peer_id << endl;
        
        PeerMessage bitfield_msg; receive_peer_message(sock, bitfield_msg);
        
        if (reserved & 0x10) {
            int meta_id = perform_extension_handshake(sock);
            if (meta_id != -1) cout << "Peer Metadata Extension ID: " << meta_id << endl;
        }
        close(sock);
    } 
    else if (command == "magnet_info" || command == "magnet_download_piece" || command == "magnet_download") {
        string mag_str = (command == "magnet_info") ? argv[2] : argv[4];
        MagnetLink m = parse_magnet_link(mag_str);
        vector<Peer> peers = fetch_peers(m.tracker_url, m.hash_bytes, 999);
        
        char reserved; string peer_id;
        int sock = connect_and_handshake(peers[0], m.hash_bytes, true, reserved, peer_id);
        
        PeerMessage dummy_msg; receive_peer_message(sock, dummy_msg); // Wait for bitfield
        
        long file_length = 0, piece_length = 0; string all_hashes;

        if (reserved & 0x10) {
            int peer_meta_id = perform_extension_handshake(sock);
            
            if (peer_meta_id != -1) {
                // Request Metadata
                string req_payload = "d8:msg_typei0e5:piecei0ee";
                uint32_t req_len = htonl(2 + req_payload.length());
                vector<char> req_msg(4 + 2 + req_payload.length());
                memcpy(req_msg.data(), &req_len, 4);
                req_msg[4] = 20; req_msg[5] = (char)peer_meta_id;
                memcpy(req_msg.data() + 6, req_payload.c_str(), req_payload.length());
                send(sock, req_msg.data(), req_msg.size(), 0);

                // Receive Metadata
                PeerMessage msg;
                while (receive_peer_message(sock, msg)) {
                    if (msg.id == 20 && msg.payload.size() > 0 && msg.payload[0] == 1) { // Data message
                        string payload_str(msg.payload.begin() + 1, msg.payload.end());
                        size_t bencode_end = 0;
                        json ext_dict = decode_helper(payload_str, bencode_end);
                        
                        if (ext_dict.contains("msg_type") && ext_dict["msg_type"] == 1) {
                            string raw_meta = payload_str.substr(bencode_end);
                            json info_json = decode_bencoded_value(raw_meta);
                            
                            file_length = info_json.contains("length") ? info_json["length"].get<long>() : 0;
                            piece_length = info_json["piece length"].get<long>();
                            all_hashes = info_json["pieces"].get<string>();
                            
                            if (command == "magnet_info") {
                                cout << "Tracker URL: " << m.tracker_url << "\nLength: " << file_length << "\nInfo Hash: " << calculate_sha1(raw_meta) << "\nPiece Length: " << piece_length << "\nPiece Hashes:\n";
                                for (size_t i = 0; i < all_hashes.length(); i += 20) cout << to_hex(all_hashes.substr(i, 20)) << endl;
                            }
                            break;
                        }
                    }
                }
            }
        }

        if (command == "magnet_download_piece" || command == "magnet_download") {
            
            // --- ADD THIS LINE ---
            wait_for_unchoke(sock);
            
            if (command == "magnet_download_piece") {
                int p_idx = stoi(argv[5]);
                long size = (p_idx * piece_length + piece_length > file_length) ? file_length - (p_idx * piece_length) : piece_length;
                vector<char> data = download_piece_helper(sock, p_idx, size);
                
                ofstream out(argv[3], ios::binary);
                out.write(data.data(), data.size());
                cout << "Piece " << p_idx << " downloaded to " << argv[3] << endl;
            } 
            else if (command == "magnet_download") {
                int num_pieces = (file_length + piece_length - 1) / piece_length;
                ofstream out(argv[3], ios::binary);
                
                for (int p_idx = 0; p_idx < num_pieces; ++p_idx) {
                    long size = (p_idx == num_pieces - 1) ? file_length - (p_idx * piece_length) : piece_length;
                    vector<char> data = download_piece_helper(sock, p_idx, size);
                    out.write(data.data(), data.size());
                    cout << "Downloaded piece " << p_idx << endl;
                }
                out.close();
                cout << "Download complete: " << argv[3] << endl;
            }
        }
        close(sock);
    } else {
        cerr << "unknown command: " << command << endl; return 1;
    }
    return 0;
}