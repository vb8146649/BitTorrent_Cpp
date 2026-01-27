#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <cstdlib>
#include <fstream>

#include "lib/nlohmann/json.hpp"

using json = nlohmann::json;
using namespace std;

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
            
        } catch (const exception& e) {
            cerr << "Error parsing torrent file: " << e.what() << endl;
            return 1;
        }
    } else {
        cerr << "unknown command: " << command << endl;
        return 1;
    }

    return 0;
}
