#region Copyright

// ===============================================================================
//   Project Name        :    DtlsUdpBlazorApp
//   Project Description :
//   ===============================================================================
//   File Name           :    CommunicationStats.cs
//   File Version        :    v1.0.0.0
//   File Description    :
//   Author              :    wonderlive
//   Create Time         :    2025-11-25 14:11
//   Update Time         :    2025-11-25 14:48
// 
//   ===============================================================================
//      _____  _____  / /_
//     / ___/ / ___/ / __/
//    (__  ) / /__  / /_
//   /____/  \___/  \__/     Copyright © 2025 SCT Tech. Co., Ltd. All rights reserved.
//   ===============================================================================

#endregion

namespace DtlsUdpBlazorApp.Services;

/// <summary>
/// 通信统计信息
/// </summary>
public class CommunicationStats
{
    public long     TotalBytesSent            { get; set; }
    public long     TotalBytesReceived        { get; set; }
    public long     TotalBytesTransferred     => TotalBytesSent + TotalBytesReceived;
    public int      TotalMessagesSent         { get; set; }
    public int      TotalMessagesReceived     { get; set; }
    public int      TotalMessages             => TotalMessagesSent + TotalMessagesReceived;
    public int      ActiveConnections         { get; set; }
    public int      PeakConcurrentConnections { get; set; }
    public TimeSpan Uptime                    { get; set; }
    public double   AverageProcessingTime     { get; set; }
    public bool     IsServerRunning           { get; set; }
    public bool     IsClientConnected         { get; set; }

    // 格式化显示属性
    public string FormattedTotalBytesTransferred => FormatBytes(TotalBytesTransferred);
    public string FormattedUptime                => Uptime.ToString(@"dd\:hh\:mm\:ss");
    public string FormattedAverageProcessingTime => $"{AverageProcessingTime:F2} ms";

    private string FormatBytes(long bytes)
    {
        if (bytes < 1024)
            return $"{bytes} B";
        else if (bytes < 1024 * 1024)
            return $"{(bytes / 1024.0):F2} KB";
        else
            return $"{(bytes / (1024.0 * 1024.0)):F2} MB";
    }
}