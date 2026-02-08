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

// --- Helper: Write Callback for CURL ---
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



int main(int argc, char* argv[]) {
    // Flush after every cout / cerr
    cout << unitbuf;
    cerr << unitbuf;

    if (argc < 2) {
        cerr << "Usage: " << argv[0] << " decode <encoded_value>" << endl;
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
            // 1. Get General Info (Tracker URL, File Length)
            json info_json = decode_bencoded_value(content);
            string tracker_url = info_json["announce"].get<string>();
            long file_length = info_json["info"]["length"];

            // 2. Get Info Hash (Raw Bytes)
            string info_hash_raw=get_bencoded_value_raw(content, "info");
            

            // 3. Prepare HTTP Request
            CURL* curl;
            CURLcode res;
            string readBuffer;

            // Build Query Parameters
            string query_params = "?";
            query_params += "info_hash=" + url_encode(calculate_sha1_bytes(info_hash_raw));
            query_params += "&peer_id=00112233445566778899"; // Fixed 20-byte string
            query_params += "&port=6881";
            query_params += "&uploaded=0";
            query_params += "&downloaded=0";
            query_params += "&left=" + to_string(file_length);
            query_params += "&compact=1";

            string full_url = tracker_url + query_params;

            // 4. Send GET Request via libcurl
            curl = curl_easy_init();
            if (curl) {
                curl_easy_setopt(curl, CURLOPT_URL, full_url.c_str());
                curl_easy_setopt(curl, CURLOPT_WRITEFUNCTION, WriteCallback);
                curl_easy_setopt(curl, CURLOPT_WRITEDATA, &readBuffer);
                res = curl_easy_perform(curl);
                curl_easy_cleanup(curl);
            }

            // // 5. Parse "peers" from Response
            string peers_element = get_bencoded_value_raw(readBuffer, "peers");
        
            // 6. Print Peers (IP:Port)
            // Each peer is 6 bytes: 4 bytes IP, 2 bytes Port (Big Endian)
            if (!peers_element.empty()) {
            // peers_element is "18:xyxyxy...". We need to strip the "18:" prefix.
                size_t colon_pos = peers_element.find(':');
                if (colon_pos != string::npos) {
                    string peers_binary = peers_element.substr(colon_pos + 1);
                    
                    // Iterate every 6 bytes
                    for (size_t i = 0; i < peers_binary.length(); i += 6) {
                        if (i + 6 > peers_binary.length()) break;
                        
                        // (Printing Logic remains the same)
                        unsigned char ip[4];
                        ip[0] = peers_binary[i];
                        ip[1] = peers_binary[i+1];
                        ip[2] = peers_binary[i+2];
                        ip[3] = peers_binary[i+3];

                        unsigned char port_bytes[2];
                        port_bytes[0] = peers_binary[i+4];
                        port_bytes[1] = peers_binary[i+5];
                        uint16_t port = (port_bytes[0] << 8) | port_bytes[1];

                        cout << (int)ip[0] << "." << (int)ip[1] << "." 
                            << (int)ip[2] << "." << (int)ip[3] << ":" << port << endl;
                    }
                }
            }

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
    }else {
        cerr << "unknown command: " << command << endl;
        return 1;
    }

    return 0;
}
