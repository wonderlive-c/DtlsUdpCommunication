using System;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DTLS加密助手类
    /// </summary>
    public static class DtlsCryptoHelper
    {
        /// <summary>
        /// 生成自签名证书
        /// </summary>
        /// <param name="subjectName">证书主题名称</param>
        /// <returns>生成的X509证书</returns>
        public static X509Certificate2 GenerateSelfSignedCertificate(string subjectName)
        {
            using (var rsa = RSA.Create(2048))
            {
                var request = new CertificateRequest(
                                                     $"CN={subjectName}",
                                                     rsa,
                                                     HashAlgorithmName.SHA256,
                                                     RSASignaturePadding.Pkcs1);

                // 添加基本扩展
                request.CertificateExtensions.Add(
                                                  new X509BasicConstraintsExtension(true, false, 0, true));

                request.CertificateExtensions.Add(
                                                  new X509KeyUsageExtension(
                                                                            X509KeyUsageFlags.DigitalSignature | X509KeyUsageFlags.KeyEncipherment,
                                                                            true));

                request.CertificateExtensions.Add(
                                                  new X509EnhancedKeyUsageExtension(
                                                                                    new OidCollection { new Oid("1.3.6.1.5.5.7.3.1") }, // Server Authentication
                                                                                    false));

                // 创建证书
                var certificate = request.CreateSelfSigned(
                                                           DateTimeOffset.Now,
                                                           DateTimeOffset.Now.AddYears(1));

                // 返回可导出私钥的证书
                return new X509Certificate2(
                                            certificate.Export(X509ContentType.Pfx, ""),
                                            "",
                                            X509KeyStorageFlags.Exportable);
            }
        }

        /// <summary>
        /// 使用AES加密数据
        /// </summary>
        /// <param name="data">要加密的数据</param>
        /// <param name="key">加密密钥</param>
        /// <param name="iv">初始化向量</param>
        /// <returns>加密后的数据</returns>
        public static byte[] EncryptAes(byte[] data, byte[] key, byte[] iv)
        {
            if (data == null || data.Length == 0) throw new ArgumentNullException(nameof(data));

            using (Aes aes = Aes.Create())
            {
                aes.Key     = key;
                aes.IV      = iv;
                aes.Mode    = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using (var encryptor = aes.CreateEncryptor(aes.Key, aes.IV))
                using (System.IO.MemoryStream msEncrypt = new System.IO.MemoryStream())
                {
                    using (System.Security.Cryptography.CryptoStream csEncrypt = new System.Security.Cryptography.CryptoStream(
                                                                                                                               msEncrypt,
                                                                                                                               encryptor,
                                                                                                                               System.Security.Cryptography.CryptoStreamMode.Write))
                    {
                        csEncrypt.Write(data, 0, data.Length);
                        csEncrypt.FlushFinalBlock();
                    }

                    return msEncrypt.ToArray();
                }
            }
        }

        /// <summary>
        /// 使用AES解密数据
        /// </summary>
        /// <param name="encryptedData">要解密的数据</param>
        /// <param name="key">解密密钥</param>
        /// <param name="iv">初始化向量</param>
        /// <returns>解密后的数据</returns>
        public static byte[] DecryptAes(byte[] encryptedData, byte[] key, byte[] iv)
        {
            if (encryptedData == null || encryptedData.Length == 0) throw new ArgumentNullException(nameof(encryptedData));

            using (Aes aes = Aes.Create())
            {
                aes.Key     = key;
                aes.IV      = iv;
                aes.Mode    = CipherMode.CBC;
                aes.Padding = PaddingMode.PKCS7;

                using (var decryptor = aes.CreateDecryptor(aes.Key, aes.IV))
                using (System.IO.MemoryStream msDecrypt = new System.IO.MemoryStream(encryptedData))
                using (System.Security.Cryptography.CryptoStream csDecrypt = new System.Security.Cryptography.CryptoStream(
                                                                                                                           msDecrypt,
                                                                                                                           decryptor,
                                                                                                                           System.Security.Cryptography.CryptoStreamMode.Read))
                {
                    using (System.IO.MemoryStream resultStream = new System.IO.MemoryStream())
                    {
                        csDecrypt.CopyTo(resultStream);
                        return resultStream.ToArray();
                    }
                }
            }
        }

        /// <summary>
        /// 生成随机密钥
        /// </summary>
        /// <param name="size">密钥大小（字节）</param>
        /// <returns>随机生成的密钥</returns>
        public static byte[] GenerateRandomKey(int size = 32)
        {
            byte[] key = new byte[size];
            using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(key); }

            return key;
        }

        /// <summary>
        /// 生成随机IV
        /// </summary>
        /// <param name="size">IV大小（字节）</param>
        /// <returns>随机生成的IV</returns>
        public static byte[] GenerateRandomIV(int size = 16)
        {
            byte[] iv = new byte[size];
            using (var rng = RandomNumberGenerator.Create()) { rng.GetBytes(iv); }

            return iv;
        }

        /// <summary>
        /// 计算数据的SHA256哈希值
        /// </summary>
        /// <param name="data">要计算哈希的数据</param>
        /// <returns>哈希值</returns>
        public static byte[] ComputeSha256Hash(byte[] data)
        {
            using (SHA256 sha256 = SHA256.Create()) { return sha256.ComputeHash(data); }
        }

        /// <summary>
        /// 计算字符串的SHA256哈希值
        /// </summary>
        /// <param name="input">要计算哈希的字符串</param>
        /// <returns>哈希值的十六进制字符串表示</returns>
        public static string ComputeSha256HashString(string input)
        {
            byte[] data      = Encoding.UTF8.GetBytes(input);
            byte[] hashBytes = ComputeSha256Hash(data);
            return BitConverter.ToString(hashBytes).Replace("-", "").ToLowerInvariant();
        }
    }
}