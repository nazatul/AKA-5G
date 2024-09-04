//5G-AKA' without SQN and MAC Failure

#include "httplib/httplib.h"
#include "crypto/cryptlib.h"
#include "crypto/eccrypto.h"
#include "crypto/osrng.h"
#include "crypto/asn.h"
#include "crypto/oids.h"
#include "crypto/rijndael.h"
#include "crypto/modes.h"
#include "crypto/files.h"
#include "crypto/hex.h"
#include "crypto/sha.h"

#include <iostream>
#include <chrono>

using namespace CryptoPP;
using namespace std;

string sb_to_string(SecByteBlock sb){
    return std::string(reinterpret_cast<const char*>(sb.data()), sb.size());
}

SecByteBlock string_to_sb(string s) {
    SecByteBlock sb((const CryptoPP::byte*)s.data(), s.size());
    return sb;
}

string ID_HN = "ID_HN@abc.com";
string ID_SN, K_SEAF_p, xR_enc_1, iv, ctSUPI_star;
string c0, c1, MAC_E, MAC;
string HxRES_star, R, R_HN, K_SEAF;
const int sqn_size = 32;
long period = 0;
httplib::Client cli("http://127.0.0.1:8080");

string url_encode(const string &value) {
    ostringstream escaped;
    escaped.fill('0');
    escaped << hex;

    for (string::const_iterator i = value.begin(), n = value.end(); i != n; ++i) {
        string::value_type c = (*i);

        // Keep alphanumeric and other accepted characters intact
        if (isalnum(c) || c == '-' || c == '_' || c == '.' || c == '~') {
            escaped << c;
            continue;
        }

        // Any other characters are percent-encoded
        escaped << uppercase;
        escaped << '%' << setw(2) << int((unsigned char) c);
        escaped << nouppercase;
    }

    return escaped.str();
}

string my_sha256(string n, SecByteBlock sb){
    string s = sb_to_string(sb);
    string msg = "" + n + s;
    string result;
    SHA256 hash;
    
    hash.Update((const CryptoPP::byte*)msg.data(), msg.size());
    result.resize(hash.DigestSize());
    hash.Final((CryptoPP::byte*)&result[0]);
    return result;
}

string urlDecode(string &SRC) {
    string ret;
    char ch;
    int i, ii;
    for (i=0; i<SRC.length(); i++) {
        if (SRC[i]=='%') {
            sscanf(SRC.substr(i+1,2).c_str(), "%x", &ii);
            ch=static_cast<char>(ii);
            ret+=ch;
            i=i+2;
        } else {
            ret+=SRC[i];
        }
    }
    return (ret);
}

vector<string> customSplit(string str, char separator) {
    vector < string > strings;
    int startIndex = 0, endIndex = 0;
    for (int i = 0; i <= str.size(); i++) {
        
        // If we reached the end of the word or the end of the input.
        if (str[i] == separator || i == str.size()) {
            endIndex = i;
            string temp;
            temp.append(str, startIndex, endIndex - startIndex);
            strings.push_back(temp);
            startIndex = endIndex + 1;
        }
    }
    return strings;
}


int main(void)
{
    
    ID_SN = cli.Get("/ID_SN") -> body;
    cout << ID_SN << endl;


    httplib::Server svr;
    svr.Get("/ID_HN", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(ID_HN, "text/plain");
    });

    svr.Get("/execute", [](const httplib::Request& req, httplib::Response& res) {
        
        cout << "hello from service network." << endl;
        c0 = req.get_param_value("c0");
        c1 = req.get_param_value("c1");
        MAC_E = req.get_param_value("MAC_E");
        ID_HN = req.get_param_value("ID_HN");
        iv = req.get_param_value("iv");
        cout << "request params: " << req.target << endl;
        string url = "/execute?c0=" + url_encode(c0)
            + "&c1=" + url_encode(c1)
            + "&MAC_E=" + url_encode(MAC_E)
            + "&ID_HN=" + url_encode(ID_HN)
            + "&ID_SN=" + url_encode(ID_SN)
            + "&iv=" + url_encode(iv);
        cout << "url: " << url << endl;
        string result = cli.Get(url) -> body;
        cout << "result1: " << result << endl;
        vector<string> strings = customSplit(result, '|');
        R = urlDecode(strings[0]);
        string CONC = urlDecode(strings[1]);
        MAC = urlDecode(strings[2]);
        HxRES_star = urlDecode(strings[3]);
        K_SEAF = urlDecode(strings[4]);
        
        string response =  url_encode(R) + "|" + url_encode(CONC) + "|" +  url_encode(MAC);
        res.set_content(response, "text/plain");
    });

    svr.Get("/getResult", [](const httplib::Request& req, httplib::Response& res) {
        cout << "getResult called" << endl;
        cout << "request params: " << req.target << endl;
        string RES_star = req.get_param_value("RES_star");

        const auto p0 = std::chrono::system_clock::now();

        SecByteBlock sha_msg, sha_msg2;
        sha_msg.Assign(string_to_sb(R));
        sha_msg.Append(string_to_sb(RES_star));
        string HxRES_star_check = my_sha256("", sha_msg);

        auto compare_result = HxRES_star.compare(HxRES_star_check);
        const auto p1 = std::chrono::system_clock::now();

        period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();

        if (compare_result != 0){
            cout << "HxRES_star check failed." << endl;
            res.set_content("Failed", "text/plain");
        }else {
            cout << "HxRES_star check success." << endl;
           
            string url = "/execute2?RES_star=" + url_encode(RES_star)
                + "&c0=" + url_encode(c0)
                + "&c1=" + url_encode(c1)
                + "&MAC_E=" + url_encode(MAC_E);
            cout << "url: " << url << endl;
            string result = cli.Get(url) -> body;
            cout << "result: " << result << endl;
            res.set_content(result, "text/plain");

            cout << "Total time cost: " << period << " microseconds" << endl;
            std::ofstream outfile;
            outfile.open("5G-AKA-Prime-SQN-SN.txt", std::ios_base::app); // append instead of overwrite
            outfile << period << endl; 
            period = 0;
        }

        

        
        
        
    });

    svr.Get("/syncFailure", [](const httplib::Request& req, httplib::Response& res) {
        cout << "getResult called" << endl;
        cout << "request params: " << req.target << endl;
        string CONC_star = req.get_param_value("CONC_star");
        string MACS = req.get_param_value("MACS");
        string url = "/syncFailure?CONC_star=" + url_encode(CONC_star)
            + "&MACS=" + url_encode(MACS)
            + "&R=" + url_encode(R)
            + "&c0=" + url_encode(c0)
            + "&c1=" + url_encode(c1)
            + "&MAC_E=" + url_encode(MAC_E);
        string result = cli.Get(url) -> body;
        cout << "result: " << result << endl;
        res.set_content(result, "text/plain");
    });

    svr.listen("0.0.0.0", 8081);
}
