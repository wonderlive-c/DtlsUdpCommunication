namespace DtlsUdpBlazorApp.Services;

/// <summary>
/// 消息信息类
/// </summary>
public class MessageInfo
{
    public required string           Message        { get; set; }
    public required string           Sender         { get; set; }
    public          DateTime         Timestamp      { get; set; }
    public          MessageDirection Direction      { get; set; }
    public required string           RemoteEndpoint { get; set; }
    public required string           SessionId      { get; set; }
    public          bool             IsBroadcast    { get; set; } = false;

    public string TimeDisplay      => Timestamp.ToString("HH:mm:ss.fff");
    public string DisplayDirection => Direction == MessageDirection.Incoming ? "接收" : "发送";
    public string DisplayClass     => Direction == MessageDirection.Incoming ? "message-incoming" : "message-outgoing";
}