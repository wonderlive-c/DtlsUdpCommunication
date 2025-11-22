using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using DtlsUdpLibrary;

namespace DtlsUdpBlazorApp.Services
{
    /// <summary>
    /// 证书管理服务，提供证书的生成、导入、导出等功能
    /// </summary>
    public class CertificateManagerService
    {
        private readonly ILogger<CertificateManagerService> _logger;
        private X509Certificate2? _currentCertificate;

        /// <summary>
        /// 当前使用的证书
        /// </summary>
        public X509Certificate2? CurrentCertificate => _currentCertificate;

        /// <summary>
        /// 证书是否有效
        /// </summary>
        public bool IsCertificateValid => _currentCertificate != null && 
            _currentCertificate.NotBefore <= DateTime.Now && 
            _currentCertificate.NotAfter >= DateTime.Now;
            
        /// <summary>
        /// 证书剩余有效期天数
        /// </summary>
        public int CertificateRemainingDays => _currentCertificate != null ? 
            (int)(_currentCertificate.NotAfter - DateTime.Now).TotalDays : -1;
            
        /// <summary>
        /// 证书过期预警阈值（天）
        /// </summary>
        public int CertificateWarningThreshold { get; set; } = 30;
        
        /// <summary>
        /// 证书过期紧急阈值（天）
        /// </summary>
        public int CertificateCriticalThreshold { get; set; } = 7;
        
        /// <summary>
        /// 证书是否需要过期预警
        /// </summary>
        public bool NeedsCertificateWarning => IsCertificateValid && CertificateRemainingDays <= CertificateWarningThreshold;
        
        /// <summary>
        /// 证书是否需要紧急预警
        /// </summary>
        public bool IsCertificateCritical => IsCertificateValid && CertificateRemainingDays <= CertificateCriticalThreshold;
        
        /// <summary>
        /// 获取证书状态描述
        /// </summary>
        /// <returns>证书状态描述文本</returns>
        public string GetCertificateStatusDescription()
        {
            if (_currentCertificate == null)
            {
                return "未设置证书";
            }
            
            if (!IsCertificateValid)
            {
                if (_currentCertificate.NotBefore > DateTime.Now)
                {
                    return "证书尚未生效";
                }
                return "证书已过期";
            }
            
            if (IsCertificateCritical)
            {
                return $"证书将在{CertificateRemainingDays}天内过期，需要立即续期！";
            }
            
            if (NeedsCertificateWarning)
            {
                return $"证书将在{CertificateRemainingDays}天内过期，建议续期";
            }
            
            return $"证书有效期剩余{CertificateRemainingDays}天";
        }
        
        /// <summary>
        /// 一键续期证书
        /// </summary>
        /// <param name="newValidityDays">新证书有效期天数</param>
        /// <returns>是否续期成功</returns>
        /// <summary>
        /// 证书变更事件
        /// </summary>
        public event EventHandler? OnCertificateChanged;
        
        private string? _certificateFilePath;
        private string? _certificatePassword;
        
        /// <summary>
        /// 一键续期证书
        /// </summary>
        /// <param name="newValidityDays">新证书有效期天数</param>
        /// <returns>是否续期成功</returns>
        public async Task<bool> RenewCertificateAsync(int newValidityDays = 365)
        {
            try
            {
                if (_currentCertificate == null)
                {
                    return false;
                }
                
                // 保留原证书的主题信息
                string commonName = _currentCertificate.GetNameInfo(System.Security.Cryptography.X509Certificates.X509NameType.SimpleName, false);
                
                // 创建新的证书（使用默认值填充缺失的参数）
                X509Certificate2 newCertificate = GenerateSelfSignedCertificate(
                    subject: commonName,
                    organization: "Renewed Organization",
                    organizationalUnit: "Renewed Unit",
                    keySize: 2048,
                    validityDays: newValidityDays);
                
                // 更新当前证书
                _currentCertificate = newCertificate;
                
                // 通知证书变更事件
                OnCertificateChanged?.Invoke(this, EventArgs.Empty);
                
                // 更新证书文件（如果之前有保存过）
                if (!string.IsNullOrEmpty(_certificateFilePath))
                {
                    byte[] pfxData = newCertificate.Export(X509ContentType.Pfx, _certificatePassword);
                    await File.WriteAllBytesAsync(_certificateFilePath, pfxData);
                }
                
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "续期证书失败");
                return false;
            }
        }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="logger">日志记录器</param>
        public CertificateManagerService(ILogger<CertificateManagerService> logger)
        {
            _logger = logger;
        }

        /// <summary>
        /// 生成自签名证书
        /// </summary>
        /// <param name="subject">证书主题</param>
        /// <param name="organization">组织名称</param>
        /// <param name="organizationalUnit">组织单位</param>
        /// <param name="keySize">密钥长度</param>
        /// <param name="validityDays">有效期（天）</param>
        /// <returns>生成的证书</returns>
        public X509Certificate2 GenerateSelfSignedCertificate(string subject, string organization, 
            string organizationalUnit, int keySize = 2048, int validityDays = 365)
        {
            try
            {
                _logger.LogInformation($"开始生成自签名证书: {subject}");
                
                // 创建加密选项
                var encryptionOptions = new DtlsEncryptionOptions
                {
                    CertificateRsaKeySize = keySize,
                    CertificateValidityDays = validityDays
                };
                
                // 构建完整的主题名称
                string fullSubjectName = $"CN={subject}, O={organization}, OU={organizationalUnit}";
                
                // 使用DtlsCryptoHelper生成证书
                var certificate = DtlsCryptoHelper.GenerateSelfSignedCertificate(
                    subjectName: fullSubjectName,
                    options: encryptionOptions);
                
                _currentCertificate = certificate;
                _logger.LogInformation("自签名证书生成成功");
                return certificate;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "生成自签名证书失败");
                throw;
            }
        }

        /// <summary>
        /// 从PFX文件导入证书
        /// </summary>
        /// <param name="certificateData">证书数据</param>
        /// <param name="password">证书密码</param>
        /// <returns>导入的证书</returns>
        public X509Certificate2 ImportCertificate(byte[] certificateData, string password = "")
        {
            try
            {
                _logger.LogInformation("开始导入证书");
                
                // 导入证书
                var certificate = new X509Certificate2(
                    certificateData,
                    password,
                    X509KeyStorageFlags.Exportable | 
                    X509KeyStorageFlags.PersistKeySet |
                    X509KeyStorageFlags.MachineKeySet);
                
                // 验证证书是否包含私钥（DTLS需要私钥）
                if (!certificate.HasPrivateKey)
                {
                    throw new InvalidOperationException("导入的证书没有私钥，无法用于DTLS通信");
                }
                
                _currentCertificate = certificate;
                _logger.LogInformation("证书导入成功");
                return certificate;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "导入证书失败");
                throw;
            }
        }

        /// <summary>
        /// 导出证书为PFX格式
        /// </summary>
        /// <param name="password">导出密码</param>
        /// <returns>证书的字节数组</returns>
        public byte[] ExportCertificatePfx(string password = "")
        {
            if (_currentCertificate == null)
            {
                throw new InvalidOperationException("没有可导出的证书");
            }

            try
            {
                _logger.LogInformation("开始导出证书（PFX格式）");
                
                // 导出为PFX格式
                var pfxData = _currentCertificate.Export(
                    X509ContentType.Pfx,
                    password);
                
                _logger.LogInformation("证书导出成功");
                return pfxData;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "导出证书失败");
                throw;
            }
        }

        /// <summary>
        /// 导出证书为CER格式（仅公钥）
        /// </summary>
        /// <returns>证书的字节数组</returns>
        public byte[] ExportCertificateCer()
        {
            if (_currentCertificate == null)
            {
                throw new InvalidOperationException("没有可导出的证书");
            }

            try
            {
                _logger.LogInformation("开始导出证书（CER格式）");
                
                // 导出为CER格式（仅公钥）
                var cerData = _currentCertificate.Export(X509ContentType.Cert);
                
                _logger.LogInformation("证书导出成功");
                return cerData;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "导出证书失败");
                throw;
            }
        }

        /// <summary>
        /// 清除当前证书
        /// </summary>
        public void ClearCertificate()
        {
            try
            {
                if (_currentCertificate != null)
                {
                    // 在Windows上，需要安全地处置证书以释放资源
                    _currentCertificate.Dispose();
                    _currentCertificate = null;
                    _logger.LogInformation("证书已清除");
                }
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "清除证书失败");
                throw;
            }
        }

        /// <summary>
        /// 获取证书信息
        /// </summary>
        /// <returns>证书信息对象</returns>
        public CertificateInfo? GetCertificateInfo()
        {
            if (_currentCertificate == null)
            {
                return null;
            }

            try
            {
                // 使用现代API获取公钥信息，避免使用过时的PublicKey.Key
                int keySize = 0;
                try
                {
                    using (var rsa = _currentCertificate.GetRSAPublicKey())
                    {
                        if (rsa != null)
                        {
                            keySize = rsa.KeySize;
                        }
                        else
                        {
                            // 如果不是RSA密钥，尝试其他算法
                            using (var ecdsa = _currentCertificate.GetECDsaPublicKey())
                            {
                                if (ecdsa != null)
                                {
                                    keySize = ecdsa.KeySize;
                                }
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "无法获取证书密钥大小");
                    keySize = 0;
                }

                var certificateInfo = new CertificateInfo
                {
                    Subject = _currentCertificate.Subject,
                    Issuer = _currentCertificate.Issuer,
                    SerialNumber = _currentCertificate.SerialNumber ?? string.Empty,
                    NotBefore = _currentCertificate.NotBefore,
                    NotAfter = _currentCertificate.NotAfter,
                    HasPrivateKey = _currentCertificate.HasPrivateKey,
                    KeyAlgorithm = _currentCertificate.GetKeyAlgorithm(),
                    KeySize = keySize,
                    SignatureAlgorithm = _currentCertificate.SignatureAlgorithm?.FriendlyName ?? string.Empty,
                    IsValid = IsCertificateValid
                };

                // 尝试获取证书链信息
                try
                {
                    // 创建一个空的证书存储来构建链
                    using (var store = new X509Store(StoreName.Root, StoreLocation.CurrentUser))
                    {
                        store.Open(OpenFlags.ReadOnly);
                        
                        // 构建证书链
                        var chain = new X509Chain();
                        chain.ChainPolicy.RevocationMode = X509RevocationMode.NoCheck;
                        chain.ChainPolicy.VerificationFlags = X509VerificationFlags.AllowUnknownCertificateAuthority;
                        
                        // 获取链的状态
                        bool chainIsValid = chain.Build(_currentCertificate);
                        certificateInfo.IsChainValid = chainIsValid;
                        
                        // 填充证书链信息（跳过第一个，因为它是证书本身）
                        if (chain.ChainElements.Count > 1)
                        {
                            certificateInfo.CertificateChain = new List<CertificateInfo>();
                            
                            for (int i = 1; i < chain.ChainElements.Count; i++)
                            {
                                var chainCert = chain.ChainElements[i].Certificate;
                                var chainCertInfo = new CertificateInfo
                                {
                                    Subject = chainCert.Subject,
                                    Issuer = chainCert.Issuer,
                                    SerialNumber = chainCert.SerialNumber ?? string.Empty,
                                    NotBefore = chainCert.NotBefore,
                                    NotAfter = chainCert.NotAfter,
                                    IsValid = chainCert.NotBefore <= DateTime.Now && chainCert.NotAfter >= DateTime.Now,
                                    SignatureAlgorithm = chainCert.SignatureAlgorithm?.FriendlyName ?? string.Empty
                                };
                                certificateInfo.CertificateChain.Add(chainCertInfo);
                            }
                        }
                    }
                }
                catch (Exception ex)
                {
                    _logger.LogWarning(ex, "获取证书链信息失败");
                    // 继续执行，即使无法获取链信息
                }

                return certificateInfo;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "获取证书信息失败");
                throw;
            }
        }

        /// <summary>
        /// 验证证书是否有效
        /// </summary>
        /// <returns>证书是否有效</returns>
        public bool ValidateCertificate()
        {
            if (_currentCertificate == null)
            {
                return false;
            }

            try
            {
                // 检查证书是否在有效期内
                var now = DateTime.Now;
                if (now < _currentCertificate.NotBefore || now > _currentCertificate.NotAfter)
                {
                    return false;
                }

                // 检查证书是否有私钥
                if (!_currentCertificate.HasPrivateKey)
                {
                    return false;
                }

                // 验证证书链（对于自签名证书，这会失败，所以我们跳过这一步）
                // 但在生产环境中，应该验证证书链
                
                return true;
            }
            catch (Exception ex)
            {
                _logger.LogError(ex, "验证证书失败");
                return false;
            }
        }
    }

    /// <summary>
    /// 证书信息类
    /// </summary>
    public class CertificateInfo
    {
        public string? Subject { get; set; } = string.Empty;
        public string? Issuer { get; set; } = string.Empty;
        public string? SerialNumber { get; set; } = string.Empty;
        public DateTime NotBefore { get; set; } = DateTime.MinValue;
        public DateTime NotAfter { get; set; } = DateTime.MinValue;
        public bool HasPrivateKey { get; set; } = false;
        public string? KeyAlgorithm { get; set; } = string.Empty;
        public int KeySize { get; set; } = 0;
        public string? SignatureAlgorithm { get; set; } = string.Empty;
        public bool IsValid { get; set; } = false;
        // 证书链支持
        public List<CertificateInfo>? CertificateChain { get; set; } = new List<CertificateInfo>();
        public int ChainLength => CertificateChain?.Count ?? 0;
        public bool HasChain => ChainLength > 0;
        public bool IsChainValid { get; set; } = false;
    }
}