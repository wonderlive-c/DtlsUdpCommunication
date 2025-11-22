using System;
using System.IO;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// DTLS加密配置类
    /// 用于配置DTLS加密的各种参数
    /// </summary>
    public class DtlsEncryptionOptions
    {
        /// <summary>
        /// 加密算法模式
        /// </summary>
        public CipherMode CipherMode { get; set; } = CipherMode.CBC;
        
        /// <summary>
        /// 填充模式
        /// </summary>
        public PaddingMode PaddingMode { get; set; } = PaddingMode.PKCS7;
        
        /// <summary>
        /// 密钥长度（字节）
        /// </summary>
        public int KeySizeBytes { get; set; } = 32; // 默认256位
        
        /// <summary>
        /// IV长度（字节）
        /// </summary>
        public int IvSizeBytes { get; set; } = 16; // 默认128位
        
        /// <summary>
        /// 证书哈希算法
        /// </summary>
        public HashAlgorithmName CertificateHashAlgorithm { get; set; } = HashAlgorithmName.SHA256;
        
        /// <summary>
        /// 证书有效期（天）
        /// </summary>
        public int CertificateValidityDays { get; set; } = 365;
        
        /// <summary>
        /// 证书RSA密钥大小
        /// </summary>
        public int CertificateRsaKeySize { get; set; } = 2048;
    }
    
    /// <summary>
    /// DTLS加密助手类
    /// 提供证书生成、加解密和哈希计算功能
    /// </summary>
    public static class DtlsCryptoHelper
    {
        /// <summary>
        /// 生成自签名证书
        /// </summary>
        /// <param name="subjectName">证书主题名称</param>
        /// <param name="options">加密选项</param>
        /// <returns>生成的X509证书</returns>
        public static X509Certificate2 GenerateSelfSignedCertificate(string subjectName, DtlsEncryptionOptions options)
        {
            using (var rsa = RSA.Create(options.CertificateRsaKeySize))
            {
                var request = new CertificateRequest(
                                                     $"CN={subjectName}",
                                                     rsa,
                                                     options.CertificateHashAlgorithm,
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
                                                           DateTimeOffset.Now.AddDays(options.CertificateValidityDays));

                // 返回可导出私钥的证书
                return new X509Certificate2(
                                            certificate.Export(X509ContentType.Pfx, ""),
                                            "",
                                            X509KeyStorageFlags.Exportable);
            }
        }
        
        /// <summary>
        /// 生成自签名证书（默认选项）
        /// </summary>
        /// <param name="subjectName">证书主题名称</param>
        /// <returns>生成的自签名证书</returns>
        public static X509Certificate2 GenerateSelfSignedCertificate(string subjectName)
        {
            return GenerateSelfSignedCertificate(subjectName, new DtlsEncryptionOptions());
        }

        /// <summary>
        /// 使用AES加密数据
        /// </summary>
        /// <param name="data">要加密的数据</param>
        /// <param name="key">加密密钥</param>
        /// <param name="iv">初始化向量</param>
        /// <param name="options">加密选项</param>
        /// <returns>加密后的数据</returns>
        public static byte[] EncryptAes(byte[] data, byte[] key, byte[] iv, DtlsEncryptionOptions options)
        {
            if (data == null || data.Length == 0) throw new ArgumentNullException(nameof(data));

            using (Aes aes = Aes.Create())
            {
                aes.Key     = key;
                aes.IV      = iv;
                aes.Mode    = options.CipherMode;
                aes.Padding = options.PaddingMode;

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
        /// 使用AES加密数据（默认选项）
        /// </summary>
        /// <param name="data">要加密的数据</param>
        /// <param name="key">加密密钥</param>
        /// <param name="iv">初始化向量</param>
        /// <returns>加密后的数据</returns>
        public static byte[] EncryptAes(byte[] data, byte[] key, byte[] iv)
        {
            return EncryptAes(data, key, iv, new DtlsEncryptionOptions());
        }

        /// <summary>
        /// 使用AES解密数据
        /// </summary>
        /// <param name="encryptedData">要解密的数据</param>
        /// <param name="key">解密密钥</param>
        /// <param name="iv">初始化向量</param>
        /// <param name="options">加密选项</param>
        /// <returns>解密后的数据</returns>
        public static byte[] DecryptAes(byte[] encryptedData, byte[] key, byte[] iv, DtlsEncryptionOptions options)
        {
            if (encryptedData == null || encryptedData.Length == 0) throw new ArgumentNullException(nameof(encryptedData));

            using (Aes aes = Aes.Create())
            {
                aes.Key     = key;
                aes.IV      = iv;
                aes.Mode    = options.CipherMode;
                aes.Padding = options.PaddingMode;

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
        /// 使用AES解密数据（默认选项）
        /// </summary>
        /// <param name="encryptedData">要解密的数据</param>
        /// <param name="key">解密密钥</param>
        /// <param name="iv">初始化向量</param>
        /// <returns>解密后的数据</returns>
        public static byte[] DecryptAes(byte[] encryptedData, byte[] key, byte[] iv)
        {
            return DecryptAes(encryptedData, key, iv, new DtlsEncryptionOptions());
        }

        /// <summary>
        /// 生成随机密钥
        /// </summary>
        /// <param name="options">加密选项</param>
        /// <returns>随机生成的密钥</returns>
        public static byte[] GenerateRandomKey(DtlsEncryptionOptions options)
        {
            byte[] key = new byte[options.KeySizeBytes];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(key);
            }
            return key;
        }
        
        /// <summary>
        /// 生成随机密钥（默认选项）
        /// </summary>
        /// <param name="size">密钥大小（字节）</param>
        /// <returns>随机生成的密钥</returns>
        public static byte[] GenerateRandomKey(int size = 32)
        {
            return GenerateRandomKey(new DtlsEncryptionOptions { KeySizeBytes = size });
        }

        /// <summary>
        /// 生成随机IV
        /// </summary>
        /// <param name="options">加密选项</param>
        /// <returns>随机生成的IV</returns>
        public static byte[] GenerateRandomIV(DtlsEncryptionOptions options)
        {
            byte[] iv = new byte[options.IvSizeBytes];
            using (var rng = RandomNumberGenerator.Create())
            {
                rng.GetBytes(iv);
            }
            return iv;
        }
        
        /// <summary>
        /// 生成随机IV（默认选项）
        /// </summary>
        /// <param name="size">IV大小（字节）</param>
        /// <returns>随机生成的IV</returns>
        public static byte[] GenerateRandomIV(int size = 16)
        {
            return GenerateRandomIV(new DtlsEncryptionOptions { IvSizeBytes = size });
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