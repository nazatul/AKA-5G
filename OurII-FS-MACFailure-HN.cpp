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
#include "crypto/pwdbased.h"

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
SecByteBlock SK_HN(k_size), R_HN(k_size), salt(k_size);
ECP::Point PK_HN;
string supi = "abcdefgh@abc.com";
string ID_SN = "ID_SN@abc.com";
string K_SEAF;
string xRES_star;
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

string myHMAC(SecByteBlock key, string msg){
    HMAC<SHA256> hmac(key, key.size());
    string result;
    StringSource ss2(msg, true, 
        new HashFilter(hmac,
            new StringSink(result)
        ) // HashFilter      
    ); // StringSource
    return result;
}

string myKDF(SecByteBlock password, string salt){
    const int iterationCount = 10000;
    const int size = 32;
    cout << "here" << endl;
    SecByteBlock derivedKey(size);
    PKCS5_PBKDF2_HMAC<SHA256> pbkdf2;
    string password_str = sb_to_string(password);
    cout << "here2" << endl;
    pbkdf2.DeriveKey(derivedKey, derivedKey.size(), 0, (const CryptoPP::byte*) password_str.data(), password_str.size(),
                      (const CryptoPP::byte*)salt.data(), salt.size(), iterationCount);
    cout << "here3" << endl;
    return sb_to_string(derivedKey);
}
int i = 0;
string run(string c0, string c1, string xMAC_ECIES, string MAC, string ID_HN, string ID_SN, string iv_str){
    i = i + 1;
    const auto p0 = std::chrono::system_clock::now();

    AutoSeededRandomPool prng;
    prng.GenerateBlock(R_HN, k_size);

    Integer r_HN_Scalar;
    r_HN_Scalar.Decode(R_HN, R_HN.size());

    DL_GroupParameters_EC<ECP> params = ASN1::secp256r1();
    const ECP::Point& basePoint = params.GetSubgroupGenerator();
    ECP::Point dh_HN_point = params.GetCurve().Multiply(r_HN_Scalar, basePoint);


    Integer SK_HN_int;
    SK_HN_int.Decode(SK_HN, SK_HN.size());

    SecByteBlock xC0 = string_to_sb(c0);
    ECP::Point xC0_point = sb_to_point(xC0);

    ECP::Point dh_key_point = params.GetCurve().Multiply(r_HN_Scalar, xC0_point);


    ECP::Point KDF_point = params.GetCurve().Multiply(SK_HN_int, xC0_point);

    SecByteBlock KDF_msg, f1_msg, f1_msg2, f2_msg, f3_msg, f4_msg, KDF_msg2, KDF_msg3, sha_msg, sha_msg2;
    KDF_msg.Assign(point_to_sb(KDF_point));
    // string xkUE = my_sha256("KDF", KDF_msg);
    string xkUE = myKDF(KDF_msg, sb_to_string(salt));


    // f1_msg.Assign(string_to_sb(xkUE));
    // f1_msg.Append(string_to_sb(c1));
    // string MAC_ECIES = my_sha256("1", f1_msg);
    string MAC_ECIES = myHMAC(string_to_sb(xkUE), c1);

    if (MAC_ECIES.compare(xMAC_ECIES) != 0){
        cout << "Mac Not Equal!" << endl;
    }else {
        cout << "Mac Equal!" << endl;
    }

    CBC_Mode< AES >::Decryption aesd;
    SecByteBlock iv = string_to_sb(iv_str);
    aesd.SetKeyWithIV(string_to_sb(xkUE), xkUE.size(), iv);
    string SUPI_R;
    StringSource ss(c1, true, 
            new StreamTransformationFilter(aesd,
                new StringSink(SUPI_R)
            ) // StreamTransformationFilter
        ); // StringSource
    string xR = SUPI_R.substr(supi.length());

    // f1_msg2.Assign(k);
    f1_msg2.Assign(string_to_sb(xkUE));
    f1_msg2.Append(xC0);
    f1_msg2.Append(string_to_sb(ID_SN));
    // string MAC_check = my_sha256("1", f1_msg2);
    string MAC_check = myHMAC(k, sb_to_string(f1_msg2));



    if (MAC.compare(MAC_check) != 0){
        cout << "Mac 2 Not Equal!" << endl;
        return "Mac Failure!";
    }else {
        cout << "Mac 2 Equal!" << endl;
    }

    f2_msg.Assign(k);
    f2_msg.Append(string_to_sb(xkUE));
    f2_msg.Append(xC0);
    string xRES = my_sha256("2", f2_msg);

   // f3_msg.Assign(k);
   // f3_msg.Append(string_to_sb(xkUE));
   // f3_msg.Append(xC0);
    string CK = my_sha256("3", f2_msg);

    ///f4_msg.Assign(k);
    //f4_msg.Append(string_to_sb(xkUE));
    //f4_msg.Append(xC0);
    string IK = my_sha256("4", f2_msg);

    KDF_msg2.Assign(string_to_sb(CK));
    KDF_msg2.Append(string_to_sb(IK));
    KDF_msg2.Append(string_to_sb(xRES));
    KDF_msg2.Append(point_to_sb(dh_key_point));
    KDF_msg2.Append(string_to_sb(ID_SN));
    // string xRES_star = my_sha256("KDF", KDF_msg2);
    string xRES_star = myKDF(KDF_msg2, sb_to_string(salt));

    KDF_msg3.Assign(string_to_sb(CK));
    KDF_msg3.Append(string_to_sb(IK));
    KDF_msg3.Append(string_to_sb(xkUE));
    KDF_msg3.Append(string_to_sb(xR));
    KDF_msg3.Append(point_to_sb(dh_key_point));
    KDF_msg3.Append(string_to_sb(ID_SN));
    // K_SEAF = my_sha256("KDF", KDF_msg3);
    K_SEAF = myKDF(KDF_msg3, sb_to_string(salt));

    sha_msg.Assign(string_to_sb(xRES_star));
    sha_msg.Append(xC0);
    sha_msg.Append(point_to_sb(dh_HN_point));
    string HxRES_star = my_sha256("", sha_msg);

    sha_msg2.Assign(string_to_sb(K_SEAF));
    sha_msg2.Append(point_to_sb(dh_key_point));
    sha_msg2.Append(string_to_sb(ID_SN));
    string MAC_star = my_sha256("", sha_msg2);

    const auto p1 = std::chrono::system_clock::now();
    period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
    cout << "All good step 1." << endl;
    // cout << "RES_star: " << xRES_star << endl;
    // cout << "c0: " << c0 << endl;
    // cout << "dh_HN: " << point_to_string(dh_HN_point) << endl;
    // cout << "dh_key: " << point_to_string(dh_key_point) << endl;
    // cout << "RES: " << xRES << endl;
    // cout << "CK: " << CK << endl;
    // cout << "HxRES_star: " << HxRES_star << endl;
    cout << "HxRES_star: " << HxRES_star.length() << endl; 
    cout << "dh_HN: " << point_to_string(dh_HN_point).length() << endl;
    
    cout << "R_HN len: " << R_HN.size() << endl; 
    if (i % 2 != 0) {                            // This loop captures the computation time for a sqn failure at HN side
        std::ofstream outfile;
        outfile.open("OurII-UpToMACFailure-FS-HN.txt", std::ios_base::app); // append instead of overwrite
        outfile << period << endl;
    }
    return url_encode(HxRES_star) + "|" + url_encode(MAC_star) + "|" + url_encode(point_to_string(dh_HN_point)) + "|" + url_encode(K_SEAF);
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
        string c0, c1, MAC_ECIES, MAC, ID_SN, ID_HN, iv;
        c0 = req.get_param_value("c0");
        c1 = req.get_param_value("c1");
        MAC_ECIES = req.get_param_value("MAC_E");
        MAC = req.get_param_value("MAC");
        ID_SN = req.get_param_value("ID_SN");
        ID_HN = req.get_param_value("ID_HN");
        iv = req.get_param_value("iv");
        string result = run(c0, c1, MAC_ECIES, MAC, ID_HN, ID_SN, iv);
        res.set_content(result, "text/plain");
    });

    svr.Get("/execute2", [](const httplib::Request& req, httplib::Response& res) {
        cout << "hello" << endl;
        string kcMac = req.get_param_value("kcMac");
        string RES_star = req.get_param_value("RES_star");

        string dh_HN = req.get_param_value("dh_HN");
        const auto p0 = std::chrono::system_clock::now();
        SecByteBlock sha_msg;
        sha_msg.Assign(string_to_sb(K_SEAF));
        sha_msg.Append(string_to_sb(dh_HN));
        string kcMac_check = my_sha256("", sha_msg);

        if (kcMac.compare(kcMac_check) != 0 && RES_star.compare(xRES_star) != 0){

            const auto p1 = std::chrono::system_clock::now();
            period += std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count();
            cout << "Failed!" << endl;
            res.set_content("Failed!", "text/plain");
        }else {
            const auto p1 = std::chrono::system_clock::now();
            long total = std::chrono::duration_cast<std::chrono::microseconds>(p1 - p0).count() + period;
            period = 0;
            cout << "Success!" << endl;
            res.set_content("OK", "text/plain");
            cout << "Total time cost: " << total << " microseconds" << endl;
            std::ofstream outfile;
            outfile.open("OurII-MACFailure+Success-FS-HN.txt", std::ios_base::app); // append instead of overwrite
            outfile << total << endl; 
        }
        cout << "kcMAC len: " << kcMac.size() << endl;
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
