#include <iostream>
#include <string>
#include <vector>
#include <cctype>
#include <cstdlib>

#include "lib/nlohmann/json.hpp"

using json = nlohmann::json;
using namespace std;

json decode_bencoded_value(const string& encoded_value) {
    if (isdigit(encoded_value[0])) {
        // Example: "5:hello" -> "hello"
        size_t colon_index = encoded_value.find(':');
        if (colon_index != string::npos) {
            string number_string = encoded_value.substr(0, colon_index);
            int64_t number = atoll(number_string.c_str());
            string str = encoded_value.substr(colon_index + 1, number);
            return json(str);
        } else {
            throw runtime_error("Invalid encoded value: " + encoded_value);
        }
    } else if(encoded_value[0] == 'i') {
        // Example: "i42e" -> 42
        size_t e_index = encoded_value.find('e');
        if (e_index != string::npos) {
            string number_string = encoded_value.substr(1, e_index - 1);
            int64_t number = atoll(number_string.c_str());
            return json(number);
        } else {
            throw runtime_error("Invalid encoded value: " + encoded_value);
        }
    } else {
        throw runtime_error("Unhandled encoded value: " + encoded_value);
    }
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
    } else {
        cerr << "unknown command: " << command << endl;
        return 1;
    }

    return 0;
}
