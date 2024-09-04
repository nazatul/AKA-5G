//5G-AKA' with MAC Failure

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
#include "httplib/httplib.h"
#include "crypto/ecp.h"
#include "crypto/integer.h"
#include "crypto/secblock.h"
#include "crypto/pwdbased.h"

#include <iostream>
#include <chrono>

using namespace CryptoPP;
using namespace std;


string SERVICE_NETWORK_URL = "http://127.0.0.1:8081";
string HOME_NETWORK_URL = "http://127.0.0.1:8080";
long period = 0;

string sb_to_string(SecByteBlock sb){
    return std::string(reinterpret_cast<const char*>(sb.data()), sb.size());
}

SecByteBlock string_to_sb(string s) {
    SecByteBlock sb((const CryptoPP::byte*)s.data(), s.size());
    return sb;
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


void PrintPublicKey(const DL_PublicKey_EC<ECP>& key)
{
    // Group parameters
    const DL_GroupParameters_EC<ECP>& params = key.GetGroupParameters();
    // Public key
    const ECPPoint& point = key.GetPublicElement();
    
    cout << "Modulus: " << std::hex << params.GetCurve().GetField().GetModulus() << endl;
    cout << "Cofactor: " << std::hex << params.GetCofactor() << endl;
    
    cout << "Coefficients" << endl;
    cout << "  A: " << std::hex << params.GetCurve().GetA() << endl;
    cout << "  B: " << std::hex << params.GetCurve().GetB() << endl;
    
    cout << "Base Point" << endl;
    cout << "  x: " << std::hex << params.GetSubgroupGenerator().x << endl;
    cout << "  y: " << std::hex << params.GetSubgroupGenerator().y << endl;
    
    cout << "Public Point" << endl;
    cout << "  x: " << std::hex << point.x << endl;
    cout << "  y: " << std::hex << point.y << endl;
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

ECP::Point PK_HN;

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

string run(SecByteBlock k, string supi, SecByteBlock SQN_UE, string ID_SN, string ID_HN, string salt){

    const auto p0 = std::chrono::system_clock::now();
    const int size = 128;
    AutoSeededRandomPool prng;
    SecByteBlock R1(size);
    prng.GenerateBlock(R1, size);


    Integer r1Scalar;
    r1Scalar.Decode(R1, R1.size());

    DL_GroupParameters_EC<ECP> params = ASN1::secp256r1();
    const ECP::Point& basePoint = params.GetSubgroupGenerator();
    ECP::Point c0 = params.GetCurve().Multiply(r1Scalar, basePoint);

    ECP::Point kUE_point = params.GetCurve().Multiply(r1Scalar, PK_HN);
    // size_t coordSize = kUE_point.x.ByteCount();
    // SecByteBlock serializedPoint(coordSize * 2);
    // kUE_point.x.Encode(serializedPoint, coordSize); // Encode X coordinate
    // kUE_point.y.Encode(serializedPoint + coordSize, coordSize); // Encode Y coordinate
    SecByteBlock serializedPoint = point_to_sb(kUE_point);
    // string kUE = my_sha256("KDF", serializedPoint);
    string kUE = myKDF(serializedPoint, salt);
    

    SecByteBlock iv(AES::BLOCKSIZE);

    prng.GenerateBlock(iv, iv.size());
    CBC_Mode< AES >::Encryption e_aes;
    SecByteBlock kUE_sb = string_to_sb(kUE);
    string c1;
    e_aes.SetKeyWithIV(kUE_sb, kUE_sb.size(), iv);
    StringSource s(supi + sb_to_string(R1), true, 
            new StreamTransformationFilter(e_aes,
                new StringSink(c1)
            ) // StreamTransformationFilter
        ); 
    cout << "c1: " << c1 << endl;

    string MAC_ECIES = myHMAC(kUE_sb, c1);
    
    const auto p1 = std::chrono::system_clock::now();

    string url = "/execute?c0=" + url_encode(point_to_string(c0))
            + "&c1=" + url_encode(c1)
            + "&iv=" + url_encode(sb_to_string(iv))
            + "&MAC_E=" + url_encode(MAC_ECIES)
            + "&ID_HN=" + url_encode(ID_HN);
    cout << "url: " << url << endl; 

    httplib::Client cli(SERVICE_NETWORK_URL);
    string result = cli.Get(url) -> body;

    cout << "result1: " << result << endl;
    cout << "R1: " << sb_to_string(R1) << endl;
    vector<string> strings = customSplit(result, '|');
    string R_prim = urlDecode(strings[0]);
    string xCONC = urlDecode(strings[1]);
    string xMAC = urlDecode(strings[2]);

    const auto p2 = std::chrono::system_clock::now();

    cout << "R_prim: " << R_prim << endl;
    CBC_Mode< AES >::Decryption aesd;
    aesd.SetKeyWithIV(R1, 32, iv);
    string R;
    StringSource ss(R_prim, true, 
            new StreamTransformationFilter(aesd,
                new StringSink(R)
            ) // StreamTransformationFilter
        ); // StringSource

    cout << "R: " << R << endl;
    SecByteBlock f5_msg, mac_msg, f3_msg, f4_msg, KDF_msg, KDF2_msg;
    f5_msg.Assign(k);
    f5_msg.Append(string_to_sb(R));
    string AK = my_sha256("5", f5_msg);

    string xSQN_HN = xorStrings(xCONC, AK);
    mac_msg.Assign(string_to_sb(xSQN_HN));
    mac_msg.Append(string_to_sb(R));

    string mac = myHMAC(k, sb_to_string(mac_msg));

    if (mac.compare(xMAC) != 0){
        cout << "MAC not equal!" << endl;
        
        return "Failed";
    }

    // Enable this piece of code to simulate MAC Failure.
     if (period == 0) {
         const auto p2_1 = std::chrono::system_clock::now();
         period = std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count() + std::chrono::duration_cast<std::chrono::microseconds>(p2_1 - p2).count();
         std::ofstream outfile;
         outfile.open("5G-AKA-Prime-UpToMACFailure-UE.txt", std::ios_base::app); // append instead of overwrite
         outfile << period << endl;
         return "Failed";
     }

    cout << "MAC equal!" << endl;

    if (sec_to_int(SQN_UE) <= sec_to_int(string_to_sb(xSQN_HN))){
        SQN_UE = int_to_sec(sec_to_int(string_to_sb(xSQN_HN)) + 1);
    }else{
        printSb("SQN_UE", SQN_UE);
        printSb("xSQN_HN", string_to_sb(xSQN_HN));
        




        cout << "SQN Failed!" << endl;
        string MACS = myHMAC(k, sb_to_string(SQN_UE) + R);
        SecByteBlock AK_star_msg, CONC_star_msg;
        AK_star_msg.Assign(k);
        AK_star_msg.Append(string_to_sb(R));
        string AK_star = my_sha256("5", AK_star_msg);
        printSb("k", k);
        printSb("R", string_to_sb(R));
        cout << "AK_star: " << AK_star << endl;
        string CONC_star = xorStrings(sb_to_string(SQN_UE), AK_star);
        const auto p2_1 = std::chrono::system_clock::now();
        long total = std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count() + std::chrono::duration_cast<std::chrono::microseconds>(p2_1 - p2).count();
      //  std::ofstream outfile;
      //  outfile.open("5G-AKA-Prime-UpToMACFailure-UE.txt", std::ios_base::app); // append instead of overwrite
      //  outfile << total << endl; 
        period = total;

        string url3 = "/syncFailure?CONC_star=" + url_encode(CONC_star)
            + "&MACS=" + url_encode(MACS);
        cout << "url: " << url3 << endl; 
        string result2 = cli.Get(url3) -> body;


        // run(k, supi, SQN_UE, ID_SN, ID_HN, salt);
        return "Failed";
    }

    f3_msg.Assign(k);
    f3_msg.Append(string_to_sb(R));
    string CK = my_sha256("3", f3_msg);
    string IK = my_sha256("4", f3_msg);

    KDF_msg.Assign(string_to_sb(CK));
    KDF_msg.Append(string_to_sb(IK));
    KDF_msg.Append(string_to_sb(R));
    KDF_msg.Append(string_to_sb(ID_SN));
    string RES_star = myKDF(KDF_msg, salt);

    KDF2_msg.Assign(string_to_sb(CK));
    KDF2_msg.Append(string_to_sb(IK));
    KDF2_msg.Append(string_to_sb(R));
    KDF2_msg.Append(string_to_sb(xSQN_HN));
    KDF2_msg.Append(string_to_sb(ID_SN));
    string K_SEAF = myKDF(KDF2_msg, salt);
    const auto p3 = std::chrono::system_clock::now();


    long total = std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count() + std::chrono::duration_cast<std::chrono::microseconds>(p3 - p2).count() + period;
    cout << "Period time cost: " << period << " microseconds" << endl;
    cout << "Total time cost: " << total << " microseconds" << endl;

    std::ofstream outfile;
    outfile.open("5G-AKA-Prime-MACFailure+Success-UE.txt", std::ios_base::app); // append instead of overwrite
    outfile << total << endl; 

    string url2 = "/getResult?RES_star=" + url_encode(RES_star);
    cout << "url: " << url2 << endl; 
    string result2 = cli.Get(url2) -> body;

    cout << "result: " << result2 << endl;
    cout << "MAC len: " << mac.length() << endl; 
    cout << "MAC_ECIES len: " << MAC_ECIES.length() << endl; 
    cout << "C0: " << point_to_string(c0).length() << endl; 
    cout << "C1 len: " << c1.length() << endl; 
    cout << "RES_star len: " << RES_star.length() << endl; 
    cout << "ID_HN len: " << ID_HN.length() << endl; 
    cout << "K_SEAF len: " << K_SEAF.length() << endl; 
    cout << "R len: " << R.size() << endl;
    cout << "R_Prime len: " << R_prim.size() << endl;
    cout << "R1 len: " << R1.size() << endl;
    cout << "CONC len: " << xCONC.size() << endl;
    return "OK";
}


int main (int argc, char* argv[]) {
    httplib::Client cli(HOME_NETWORK_URL);
    string k_str = cli.Get("/k") -> body;
    string salt = cli.Get("/salt") -> body;
    string SQN_HN_str = cli.Get("/SQN_HN") -> body;
    string ID_SN = cli.Get("/ID_SN") -> body;
    string supi = cli.Get("/supi") -> body;

    string PK_HN_str = cli.Get("/PK_HN") -> body;
    PK_HN = sb_to_point(string_to_sb(PK_HN_str));
    cout << "PK_HN.str: " << PK_HN_str << endl;
    cout << "PK_HN.x: " << PK_HN.x << endl;

    string ID_HN = "ID_HN@abc.com";

    SecByteBlock k = string_to_sb(k_str);
    SecByteBlock SQN_UE = string_to_sb(SQN_HN_str);
    // SecByteBlock SQN_UE = int_to_sec(sec_to_int(string_to_sb(SQN_HN_str)) + 100); // Enable this line to simulate SQN Failure.
    // run(k, supi, SQN_UE, ID_SN, ID_HN, salt);
    string r = run(k, supi, SQN_UE, ID_SN, ID_HN, salt);
    while (r == "Failed"){
        r = run(k, supi, SQN_UE, ID_SN, ID_HN, salt);
    }
}

