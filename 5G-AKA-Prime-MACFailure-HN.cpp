//5G-AKA' with MAC Failure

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
#include "crypto/pwdbased.h"
#include "httplib/httplib.h"
#include "crypto/ecp.h"
#include "crypto/integer.h"
#include "crypto/secblock.h"

#include <iostream>
#include <chrono>

using namespace CryptoPP;
using namespace std;

void LoadPublicKey(PublicKey& key, const string& file = "ecies.public.key");


SecByteBlock string_to_sb(string s) {
    SecByteBlock sb((const CryptoPP::byte*)s.data(), s.size());
    return sb;
}


string sb_to_string(SecByteBlock sb){
    return std::string(reinterpret_cast<const char*>(sb.data()), sb.size());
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

const int k_size = 128;
const int sqn_size = 32;
SecByteBlock k(k_size), SQN_HN(sqn_size);
SecByteBlock SK_HN(k_size), R(k_size), salt(k_size);
ECP::Point PK_HN;
string supi = "abcdefgh@abc.com";
string ID_SN = "ID_SN@abc.com";
string K_SEAF;
string xC0, xC1, xMAC_ECIES, xRES_star;
long period = 0;
void addSQN(){
    cout << "SQN_HN: " << sb_to_string(SQN_HN) << endl;
    char* chars_SQN_HN = (char*) SQN_HN.data();
    // cout << "chars size: "<< SQN_UE.size();
    bool add = true;
    for (int i = sqn_size - 1;  i >= 0; i--){
        if (add)
            chars_SQN_HN[i] ++;
        if (chars_SQN_HN[i] > 0)
            add = false;
    }
    string SQN_HN2_str =  string(chars_SQN_HN, sqn_size);
    cout << "after add: " << SQN_HN2_str << endl;
    SQN_HN = string_to_sb(SQN_HN2_str);
}

SecByteBlock point_to_sb(ECP::Point point) {
    size_t coordSize = point.x.ByteCount();
    SecByteBlock serializedPoint(coordSize * 2);
    point.x.Encode(serializedPoint, coordSize); // Encode X coordinate
    point.y.Encode(serializedPoint + coordSize, coordSize); // Encode Y coordinate
    return serializedPoint;
}

string point_to_string(ECP::Point point) {
    return sb_to_string(point_to_sb(point));
}

ECP::Point sb_to_point(SecByteBlock sb){
    size_t coordSize = sb.size() / 2;
    Integer x, y;
    x.Decode(sb, coordSize);
    y.Decode(sb + coordSize, coordSize);
    ECP::Point point(x, y);
    return point;
}

SecByteBlock get_sec_from_file(string file){
    std::ifstream fileStream(file, std::ios::binary | std::ios::ate);
    std::streamsize fileSize = fileStream.tellg();
    fileStream.seekg(0, std::ios::beg);
    SecByteBlock fileData(fileSize);

    fileStream.read(reinterpret_cast<char*>(fileData.data()), fileSize);
    fileStream.close();

    return fileData;
}

void printSb(string title, SecByteBlock sb){
    std::cout << title << ": ";
    for (size_t i = 0; i < sb.size(); ++i) {
        std::cout << std::hex << (int)sb[i];
    }
    std::cout << std::dec << std::endl;
}

string myHMAC(SecByteBlock key, string msg){
    HMAC<SHA256> hmac(key, key.size());
    string result;
    StringSource ss2(msg, true, 
        new HashFilter(hmac,
            new StringSink(result)
        ) // HashFilter      
    ); // StringSource
    // printSb("key", key);
    // cout << "key size: " << key.size() << endl;
    // printSb("msg", string_to_sb(msg));
    // cout << "msg size: " << msg.size() << endl;
    // printSb("result", string_to_sb(result));
    return result;
}


string myKDF(SecByteBlock password, string salt){
    const int iterationCount = 10000;
    const int size = 32;
    SecByteBlock derivedKey(size);
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf2;
    string password_str = sb_to_string(password);
    pbkdf2.DeriveKey(derivedKey, derivedKey.size(), 0, (const CryptoPP::byte*) password_str.data(), password_str.size(),
                      (const CryptoPP::byte*)salt.data(), salt.size(), iterationCount);
    return sb_to_string(derivedKey);
}

SecByteBlock int_to_sec(Integer i) {
    size_t byteCount = i.ByteCount();
    CryptoPP::byte* byteBuffer = new CryptoPP::byte[byteCount];
    i.Encode(byteBuffer, byteCount);

    SecByteBlock secByteBlock(byteBuffer, byteCount);
    return secByteBlock;
}

Integer sec_to_int(SecByteBlock s) {
    Integer i;
    i.Decode(s, s.size());
    return i;
}

string xorStrings(const std::string& str1, const std::string& str2) {
    // Ensure both strings are of the same length
    if (str1.length() != str2.length()) {
        std::cerr << "Strings must be of equal length for XOR operation." << std::endl;
        return "";
    }

    std::string result;
    result.reserve(str1.length());

    for (size_t i = 0; i < str1.length(); ++i) {
        // Perform XOR operation on corresponding characters
        result.push_back(str1[i] ^ str2[i]);
    }

    return result;
}
int i = 0;
string run(string c0, string c1, string xMAC_ECIES, string ID_HN, string ID_SN, string iv_str) {
    i = i + 1;
    const auto p0 = std::chrono::system_clock::now();

    AutoSeededRandomPool prng;
    prng.GenerateBlock(R, k_size);



    Integer SK_HN_int = sec_to_int(SK_HN);

    SecByteBlock xC0 = string_to_sb(c0);
    ECP::Point xC0_point = sb_to_point(xC0);

    DL_GroupParameters_EC<ECP> params = ASN1::secp256r1();
    ECP::Point KDF_point = params.GetCurve().Multiply(SK_HN_int, xC0_point);

    SecByteBlock KDF_msg, f1_msg, f1_msg2, f2_msg, f3_msg, f4_msg, f5_msg, KDF_msg2, KDF_msg3, sha_msg, sha_msg2;
    KDF_msg.Assign(point_to_sb(KDF_point));
    // string xkUE = my_sha256("KDF", KDF_msg);
    string xkUE = myKDF(KDF_msg, sb_to_string(salt));


    // f1_msg.Assign(string_to_sb(xkUE));
    // f1_msg.Append(string_to_sb(c1));
    // string MAC_ECIES = my_sha256("1", f1_msg);
    string MAC_ECIES = myHMAC(string_to_sb(xkUE), c1);

    if (MAC_ECIES.compare(xMAC_ECIES) != 0) {
        cout << "Mac Not Equal!" << endl;
    }
    else {
        cout << "Mac Equal!" << endl;


        CBC_Mode< AES >::Decryption aesd;
        SecByteBlock iv = string_to_sb(iv_str);
        aesd.SetKeyWithIV(string_to_sb(xkUE), xkUE.size(), iv);
        string SUPI_check, xR1;
        StringSource ss(c1, true,
            new StreamTransformationFilter(aesd,
                new StringSink(SUPI_check)
            ) // StreamTransformationFilter
        ); // StringSource

        if (supi.compare(SUPI_check.substr(0, supi.length())) != 0) {
            cout << "SUPI Not Equal!" << endl;
            cout << SUPI_check << endl;
        }
        else {
            cout << "SUPI Equal!" << endl;
            xR1 = SUPI_check.substr(supi.length());
        }


        f1_msg2.Assign(SQN_HN);
        f1_msg2.Append(R);
        string MAC = myHMAC(k, sb_to_string(f1_msg2));

        f5_msg.Assign(k);
        f5_msg.Append(R);
        string AK = my_sha256("5", f5_msg);


        string CONC = xorStrings(sb_to_string(SQN_HN), AK);
        cout << "Prepare R_prim" << endl;

        CBC_Mode< AES >::Encryption e_aes;
        SecByteBlock xR1_sb = string_to_sb(xR1);
        string R_prim;
        e_aes.SetKeyWithIV(xR1_sb, 32, iv);
        StringSource s(sb_to_string(R), true,
            new StreamTransformationFilter(e_aes,
                new StringSink(R_prim)
            ) // StreamTransformationFilter
        );
        cout << "R_prim: " << R_prim << endl;
        cout << "R: " << sb_to_string(R) << endl;


        //f3_msg.Assign(k);
        //f3_msg.Append(R);
        string CK = my_sha256("3", f5_msg);

        //f4_msg.Assign(k);
       // f4_msg.Append(R);
        string IK = my_sha256("4", f5_msg);

        KDF_msg2.Assign(string_to_sb(CK));
        KDF_msg2.Append(string_to_sb(IK));
        KDF_msg2.Append(R);
        KDF_msg2.Append(string_to_sb(ID_SN));
        // string xRES_star = my_sha256("KDF", KDF_msg2);
        xRES_star = myKDF(KDF_msg2, sb_to_string(salt));


        sha_msg.Assign(string_to_sb(R_prim));
        sha_msg.Append(string_to_sb(xRES_star));
        string HXRES_star = my_sha256("", sha_msg);

        sha_msg2.Assign(string_to_sb(CK));
        sha_msg2.Append(string_to_sb(IK));
        sha_msg2.Append(R);
        sha_msg2.Append(SQN_HN);
        sha_msg2.Append(string_to_sb(ID_SN));
        string K_SEAF = myKDF(sha_msg2, sb_to_string(salt));


        SQN_HN = int_to_sec(sec_to_int(SQN_HN) + 1);
        const auto p1 = std::chrono::system_clock::now();
        period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
        cout << "Period time cost: " << period << " microseconds" << endl;
        cout << "First step done." << endl;
        if (i % 2 != 0) {                            // This loop captures the computation time for a sqn failure at HN side
            std::ofstream outfile;
            outfile.open("5G-AKA-Prime-UpToMACFailure-HN.txt", std::ios_base::app); // append instead of overwrite
            outfile << period << endl;
        }
        return url_encode(R_prim) + "|" + url_encode(CONC) + "|" + url_encode(MAC) + "|" + url_encode(HXRES_star) + "|" + url_encode(K_SEAF);
    }
}

int main(void)
{
    
    AutoSeededRandomPool prng;
    // kUE, R : Random 16-bytes / 128-bits.
    prng.GenerateBlock(SK_HN, k_size);
    prng.GenerateBlock(k, k_size);
    prng.GenerateBlock(SQN_HN, sqn_size);
    prng.GenerateBlock(salt, k_size);
    


    Integer rScalar;
    rScalar.Decode(SK_HN, SK_HN.size());

    DL_GroupParameters_EC<ECP> params = ASN1::secp256r1();
    const ECP::Point& basePoint = params.GetSubgroupGenerator();
    PK_HN = params.GetCurve().Multiply(rScalar, basePoint);

    httplib::Server svr;

    svr.Get("/k", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(sb_to_string(k), "text/plain");
    });

    svr.Get("/salt", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(sb_to_string(salt), "text/plain");
    });

    svr.Get("/PK_HN", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(point_to_string(PK_HN), "text/plain");
    });


    svr.Get("/supi", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(supi, "text/plain");
    });

    svr.Get("/SQN_HN", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(sb_to_string(SQN_HN), "text/plain");
    });

    svr.Get("/ID_SN", [](const httplib::Request &, httplib::Response &res) {
        res.set_content(ID_SN, "text/plain");
    });

    svr.Get("/execute", [](const httplib::Request& req, httplib::Response& res) {
        cout << "hello" << endl;
        string ID_SN, ID_HN, iv;
        xC0 = req.get_param_value("c0");
        xC1 = req.get_param_value("c1");
        xMAC_ECIES = req.get_param_value("MAC_E");
        ID_SN = req.get_param_value("ID_SN");
        ID_HN = req.get_param_value("ID_HN");
        iv = req.get_param_value("iv");
        string result = run(xC0, xC1, xMAC_ECIES, ID_HN, ID_SN, iv);
        res.set_content(result, "text/plain");
    });

    svr.Get("/execute2", [](const httplib::Request& req, httplib::Response& res) {
        cout << "hello" << endl;
        string RES_star = req.get_param_value("RES_star");
        string c0 = req.get_param_value("c0");
        string c1 = req.get_param_value("c1");
        string MAC_E = req.get_param_value("MAC_E");
        const auto p0 = std::chrono::system_clock::now();
        if (RES_star.compare(xRES_star) != 0){
            const auto p1 = std::chrono::system_clock::now();
            period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
            cout << "xRES_star failed" << endl;
            res.set_content("failed", "text/plain");
        }else if (c0.compare(xC0) != 0 || c1.compare(xC1) != 0 || MAC_E.compare(xMAC_ECIES) != 0){
            const auto p1 = std::chrono::system_clock::now();
            period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
            cout << "SUCI failed" << endl;
            res.set_content("failed", "text/plain");
        }else{
            const auto p1 = std::chrono::system_clock::now();
            cout << "Period time cost: " << period << " microseconds" << endl;
            period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
            cout << "All Good!" << endl;
            res.set_content(supi, "text/plain");

            long total = period;
            cout << "Total time cost: " << total << " microseconds" << endl;
            std::ofstream outfile;
            outfile.open("5G-AKA-Prime-MACFailure+Success-HN.txt", std::ios_base::app); // append instead of overwrite
            outfile << total << endl; 
            outfile.close();
            period = 0;
        }
        cout << "R len: " << R.size() << endl;

    });


    svr.Get("/syncFailure", [](const httplib::Request& req, httplib::Response& res) {
        cout << "getResult called" << endl;
        cout << "request params: " << req.target << endl;
        string xCONC_star = req.get_param_value("CONC_star");
        string xMACS = req.get_param_value("MACS");
        // string R = req.get_param_value("R");
        string c0 = req.get_param_value("c0");
        string c1 = req.get_param_value("c1");
        string MAC_E = req.get_param_value("MAC_E");
        const auto p0 = std::chrono::system_clock::now();
        SecByteBlock AK_msg;
        AK_msg.Assign(k);
        AK_msg.Append(R);
        string AK_star = my_sha256("5", AK_msg);

        string SQN_UE = xorStrings(xCONC_star, AK_star);
        string MACS_check = myHMAC(k, SQN_UE + sb_to_string(R));
        printSb("k", k);
        printSb("R", R);
        cout << "AK_star: " << AK_star << endl;
        printSb("SQN_UE", string_to_sb(SQN_UE));
        if (MACS_check.compare(xMACS) != 0){
            cout << "MACS check failed!" << endl;
            res.set_content("FAILED!", "text/plain");
        }else{
            SQN_HN = int_to_sec(sec_to_int(string_to_sb(SQN_UE)) + 1);
            res.set_content("OK!", "text/plain");
        }
        const auto p1 = std::chrono::system_clock::now();
        period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
    });

    svr.Get("/hi", [](const httplib::Request &, httplib::Response &res) {
        res.set_content("Hello World!", "text/plain");
    });

    svr.listen("0.0.0.0", 8080);
}

void LoadPublicKey(PublicKey& key, const string& file)
{
    FileSource source(file.c_str(), true);
    key.Load(source);
}
