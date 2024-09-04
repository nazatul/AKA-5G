//Our protocol II with MAC Failure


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
string HxRES_star, xR, R_HN, K_SEAF;
string dh_HN;
string c0, c1, MAC_E, MAC;
const int sqn_size = 32;
long period1 = 0;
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
        MAC = req.get_param_value("MAC");
        ID_HN = req.get_param_value("ID_HN");
        iv = req.get_param_value("iv");
        cout << "request params: " << req.target << endl;
        string url = "/execute?c0=" + url_encode(c0)
            + "&c1=" + url_encode(c1)
            + "&MAC_E=" + url_encode(MAC_E)
            + "&MAC=" + url_encode(MAC)
            + "&ID_HN=" + url_encode(ID_HN)
            + "&ID_SN=" + url_encode(ID_SN)
            + "&iv=" + url_encode(iv);
        cout << "url: " << url << endl;

        string result = cli.Get(url) -> body;
        cout << "result: " << result << endl;
        vector<string> strings = customSplit(result, '|');
        HxRES_star = urlDecode(strings[0]);
        string MAC_star = urlDecode(strings[1]);
        // xR = urlDecode(strings[2]);
        // R_HN = urlDecode(strings[3]);
        dh_HN = urlDecode(strings[2]);
        K_SEAF = urlDecode(strings[3]);
        
        string response =  url_encode(MAC_star) + "|" + url_encode(dh_HN) + "|" +  url_encode(ID_SN);
        res.set_content(response, "text/plain");
    });

    svr.Get("/getResult", [](const httplib::Request& req, httplib::Response& res) {
        cout << "getResult called" << endl;
        cout << "request params: " << req.target << endl;
        string kcMac = req.get_param_value("kcMac");
        string RES_star = req.get_param_value("RES_star");
        string ID_HN = req.get_param_value("ID_HN");

        const auto p0 = std::chrono::system_clock::now();

        SecByteBlock sha_msg, sha_msg2;
        sha_msg.Assign(string_to_sb(RES_star));
        sha_msg.Append(string_to_sb(c0));
        sha_msg.Append(string_to_sb(dh_HN));
        string HxRES_star_check = my_sha256("", sha_msg);


        sha_msg2.Assign(string_to_sb(K_SEAF));
        sha_msg2.Append(string_to_sb(dh_HN));
        string kcMac_check = my_sha256("", sha_msg2);
        if (HxRES_star.compare(HxRES_star_check) != 0)
        {
            
            cout << "HxRES_star: " << HxRES_star << endl;
            cout << "HxRES_star_check: " << HxRES_star_check << endl;
            cout << "RES_star: " << RES_star << endl;
            cout << "c0: " << c0 << endl;
            cout << "dh_HN: " << dh_HN << endl;
            cout << "HxRES_star check failed." << endl;

            res.set_content("Failed", "text/plain");
            const auto p1 = std::chrono::system_clock::now();
            period1 += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();

        }
        else
        {
            if (kcMac.compare(kcMac_check) != 0)
            {
                cout << "kcMac check failed." << endl;
                res.set_content("Failed", "text/plain");
                const auto p1 = std::chrono::system_clock::now();
                period1 += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
            }
            else
            {
                const auto p1 = std::chrono::system_clock::now();
                res.set_content("OK", "text/plain");
                string url = "/execute2?kcMac=" + url_encode(kcMac) + "&RES_star=" + url_encode(RES_star)
                    + "&dh_HN=" + url_encode(dh_HN);









                cout << "url: " << url << endl;
                string result = cli.Get(url)->body;
                cout << "result: " << result << endl;


                long total = std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count()+period1;
                period1 = 0;
                cout << "Total time cost: " << total << " microseconds" << endl;

                std::ofstream outfile;
                outfile.open("OurII-MACFailure-FS-SN.txt", std::ios_base::app); // append instead of overwrite
                outfile << total << endl;
            }
        }

    });

    svr.listen("0.0.0.0", 8081);
}
