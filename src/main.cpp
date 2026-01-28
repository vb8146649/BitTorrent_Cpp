#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <cstdlib>
#include <fstream>
#include <openssl/sha.h>
#include <arpa/inet.h> // For inet_ntop (IP formatting)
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
string to_hex(const unsigned char* hash, size_t length) {
    stringstream ss;
    ss << hex << setfill('0');
    for (size_t i = 0; i < length; ++i) {
        ss << setw(2) << (int)hash[i];
    }
    return ss.str();
}

// --- Helper: Calculate SHA1 using OpenSSL ---
string calculate_sha1(const string& input) {
    unsigned char hash[SHA_DIGEST_LENGTH]; // SHA_DIGEST_LENGTH is defined as 20
    
    // 2. The core OpenSSL function call
    SHA1(reinterpret_cast<const unsigned char*>(input.c_str()), input.length(), hash);
    
    return to_hex(hash, SHA_DIGEST_LENGTH);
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
            size_t index = 0;
            if (content[index] == 'd') {
                index++; 
                while (index < content.length() && content[index] != 'e') {
                    // Read Key
                    size_t key_len = get_element_length(content, index);
                    string key_raw = content.substr(index, key_len);
                    string key_str = key_raw.substr(key_raw.find(':') + 1);
                    
                    // Move index to Value
                    index += key_len;
                    
                    // Get Value Length (This is the "Slicing" logic)
                    size_t val_len = get_element_length(content, index);
                    
                    if (key_str == "info") {
                        // WE FOUND IT!
                        // Extract exactly these bytes. No re-encoding needed.
                        string info_raw = content.substr(index, val_len);
                        cout << "Info Hash: " << calculate_sha1(info_raw) << endl;
                        break;
                    }
                    
                    // Skip this value and check the next key
                    index += val_len;
                }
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
            string info_hash_raw;
            size_t index = 0;
            // Scan for "info" key raw value
            if (content[index] == 'd') {
                index++;
                while (index < content.length() && content[index] != 'e') {
                    size_t key_len = get_element_length(content, index);
                    string key_raw = content.substr(index, key_len);
                    string key_str = key_raw.substr(key_raw.find(':') + 1);
                    index += key_len;
                    size_t val_len = get_element_length(content, index);
                    
                    if (key_str == "info") {
                        info_hash_raw = calculate_sha1_raw(content.substr(index, val_len));
                        break;
                    }
                    index += val_len;
                }
            }

            // 3. Prepare HTTP Request
            CURL* curl;
            CURLcode res;
            string readBuffer;

            // Build Query Parameters
            string query_params = "?";
            query_params += "info_hash=" + url_encode(info_hash_raw);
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

            // 5. Parse "peers" from Response
            // NOTE: We do NOT use decode_bencoded_value here because 'peers' contains
            // binary data that might violate UTF-8 rules, causing the JSON library to crash.
            // We scan manually.
            string peers_raw;
            index = 0;
            if (readBuffer.length() > 0 && readBuffer[index] == 'd') {
                index++;
                while (index < readBuffer.length() && readBuffer[index] != 'e') {
                    size_t key_len = get_element_length(readBuffer, index);
                    string key_raw = readBuffer.substr(index, key_len);
                    string key_str = key_raw.substr(key_raw.find(':') + 1);
                    index += key_len;
                    size_t val_len = get_element_length(readBuffer, index);

                    if (key_str == "peers") {
                        // Extract the string content directly
                        // format is "length:binary_data", we need the binary_data part
                        size_t colon_pos = readBuffer.find(':', index);
                        if (colon_pos != string::npos) {
                            // index points to "5:...", we need to skip "5:"
                            size_t data_start = colon_pos + 1;
                            peers_raw = readBuffer.substr(data_start, val_len - (data_start - index));
                        }
                        break;
                    }
                    index += val_len;
                }
            }

            // 6. Print Peers (IP:Port)
            // Each peer is 6 bytes: 4 bytes IP, 2 bytes Port (Big Endian)
            for (size_t i = 0; i < peers_raw.length(); i += 6) {
                if (i + 6 > peers_raw.length()) break;

                // Extract IP
                unsigned char ip[4];
                ip[0] = peers_raw[i];
                ip[1] = peers_raw[i+1];
                ip[2] = peers_raw[i+2];
                ip[3] = peers_raw[i+3];

                // Extract Port (Big Endian -> Host Endian)
                unsigned char port_bytes[2];
                port_bytes[0] = peers_raw[i+4];
                port_bytes[1] = peers_raw[i+5];
                uint16_t port = (port_bytes[0] << 8) | port_bytes[1];

                cout << (int)ip[0] << "." << (int)ip[1] << "." 
                     << (int)ip[2] << "." << (int)ip[3] << ":" << port << endl;
            }

        } catch (const exception& e) {
            cerr << "Error: " << e.what() << endl;
            return 1;
        }
    } else {
        cerr << "unknown command: " << command << endl;
        return 1;
    }

    return 0;
}
