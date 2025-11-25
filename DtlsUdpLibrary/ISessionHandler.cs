using System;
using System.Collections.Generic;
using System.Net;
using System.Threading.Tasks;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 会话处理器接口
    /// 负责管理所有DTLS会话
    /// </summary>
    public interface ISessionHandler : IDisposable
    {
        /// <summary>
        /// 获取所有活动会话
        /// </summary>
        IReadOnlyDictionary<string, ISession> ActiveSessions { get; }

        /// <summary>
        /// 会话状态变更事件
        /// </summary>
        event EventHandler<SessionStatusChangedEventArgs> SessionStatusChanged;

        /// <summary>
        /// 会话接收到消息事件
        /// </summary>
        event EventHandler<SessionMessageReceivedEventArgs> SessionMessageReceived;

        /// <summary>
        /// 初始化会话处理器
        /// </summary>
        /// <param name="udpTransport">UDP传输层</param>
        Task InitializeAsync(IUdpTransport udpTransport);

        /// <summary>
        /// 创建新会话
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <returns>创建的会话</returns>
        Task<ISession> CreateSessionAsync(IPEndPoint remoteEndPoint);

        /// <summary>
        /// 根据会话ID获取会话
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        /// <returns>找到的会话，如果不存在则返回null</returns>
        ISession GetSessionById(string sessionId);

        /// <summary>
        /// 根据远程端点获取会话
        /// </summary>
        /// <param name="remoteEndPoint">远程端点</param>
        /// <returns>找到的会话，如果不存在则返回null</returns>
        ISession GetSessionByRemoteEndPoint(IPEndPoint remoteEndPoint);

        /// <summary>
        /// 发送消息到指定会话
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        /// <param name="message">要发送的消息</param>
        Task SendMessageAsync(string sessionId, byte[] message);

        /// <summary>
        /// 断开会话连接
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        Task DisconnectSessionAsync(string sessionId);

        /// <summary>
        /// 处理接收到的UDP数据
        /// </summary>
        /// <param name="remoteEndPoint">发送方端点</param>
        /// <param name="data">接收到的数据</param>
        Task ProcessReceivedDataAsync(IPEndPoint remoteEndPoint, byte[] data);
    }
}