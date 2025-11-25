namespace DtlsUdpBlazorApp.Services;

/// <summary>
/// UDP会话信息
/// </summary>
public class UdpSessionInfo
{
    public required string   SessionId        { get; set; }
    public required string   RemoteEndPoint   { get; set; }
    public          bool     IsEncrypted      { get; set; }
    public          DateTime ConnectedTime    { get; set; }
    public          DateTime LastActivityTime { get; set; }

    public string Status             => IsEncrypted ? "加密连接" : "未加密连接";
    public string ConnectionDuration => (DateTime.Now - ConnectedTime).ToString(@"hh\:mm\:ss");
}