using System;
using System.Net;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// UDP传输层接口
    /// 负责UDP数据包的发送和接收
    /// </summary>
    public interface IUdpTransport : IDisposable
    {
        /// <summary>
        /// 获取是否已启动
        /// </summary>
        bool IsRunning { get; }

        /// <summary>
        /// 获取本地端点
        /// </summary>
        IPEndPoint LocalEndPoint { get; }

        /// <summary>
        /// 消息接收事件
        /// </summary>
        event EventHandler<UdpMessageReceivedEventArgs> MessageReceived;

        /// <summary>
        /// 启动UDP传输
        /// </summary>
        /// <param name="localPort">本地端口</param>
        /// <returns>启动操作的任务</returns>
        Task StartAsync(int localPort);

        /// <summary>
        /// 停止UDP传输
        /// </summary>
        /// <returns>停止操作的任务</returns>
        Task StopAsync();

        /// <summary>
        /// 发送数据到指定远程端点
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <param name="data">要发送的数据</param>
        /// <returns>发送操作的任务</returns>
        Task SendAsync(IPEndPoint remoteEndPoint, byte[] data);
    }

    /// <summary>
    /// UDP消息接收事件参数
    /// </summary>
    public class UdpMessageReceivedEventArgs : EventArgs
    {
        /// <summary>
        /// 获取远程端点
        /// </summary>
        public IPEndPoint RemoteEndPoint { get; }

        /// <summary>
        /// 获取接收到的数据
        /// </summary>
        public byte[] Data { get; }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <param name="data">接收到的数据</param>
        public UdpMessageReceivedEventArgs(IPEndPoint remoteEndPoint, byte[] data)
        {
            RemoteEndPoint = remoteEndPoint;
            Data = data;
        }
    }
}