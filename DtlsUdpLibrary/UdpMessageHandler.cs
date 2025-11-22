using System;
using System.Net.Sockets;
using System.Text;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// UDP消息处理器
    /// </summary>
    public static class UdpMessageHandler
    {
        /// <summary>
        /// 处理接收到的UDP数据
        /// </summary>
        /// <param name="data">接收到的数据</param>
        /// <param name="session">关联的UDP会话</param>
        /// <returns>解析出的消息字符串</returns>
        public static string ProcessReceivedData(byte[] data, UdpSession session)
        {
            if (data == null || data.Length == 0)
                return string.Empty;

            // 简单的字符串解码，如果需要加密，可以在这里添加解密逻辑
            return Encoding.UTF8.GetString(data);
        }

        /// <summary>
        /// 准备要发送的UDP数据
        /// </summary>
        /// <param name="message">要发送的消息</param>
        /// <returns>准备好的字节数组</returns>
        public static byte[] PrepareSendData(string message)
        {
            if (string.IsNullOrEmpty(message))
                throw new ArgumentNullException(nameof(message));

            // 简单的字符串编码，如果需要加密，可以在这里添加加密逻辑
            return Encoding.UTF8.GetBytes(message);
        }

        /// <summary>
        /// 记录UDP操作日志
        /// </summary>
        /// <param name="level">日志级别</param>
        /// <param name="message">日志消息</param>
        /// <param name="exception">异常信息（可选）</param>
        public static void LogUdpOperation(string level, string message, Exception? exception = null)
        {
            Console.WriteLine($"[{DateTime.Now:HH:mm:ss}] [{level}] {message}");
            if (exception != null)
            {
                Console.WriteLine($"Exception: {exception.Message}\n{exception.StackTrace}");
            }
        }
    }
}