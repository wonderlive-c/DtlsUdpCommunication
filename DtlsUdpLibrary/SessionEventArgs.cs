using System.Net;

namespace DtlsUdpLibrary
{
    /// <summary>
    /// 会话事件参数基类
    /// </summary>
    public class SessionEventArgs : System.EventArgs
    {
        /// <summary>
        /// 获取会话ID
        /// </summary>
        public string SessionId { get; }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        public SessionEventArgs(string sessionId)
        {
            SessionId = sessionId;
        }
    }

    /// <summary>
    /// 会话状态变更事件参数
    /// </summary>
    public class SessionStatusChangedEventArgs : SessionEventArgs
    {
        /// <summary>
        /// 获取新的会话状态
        /// </summary>
        public SessionStatus NewStatus { get; }

        /// <summary>
        /// 获取旧的会话状态
        /// </summary>
        public SessionStatus OldStatus { get; }

        /// <summary>
        /// 获取状态变更的原因描述
        /// </summary>
        public string Reason { get; }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        /// <param name="newStatus">新的会话状态</param>
        /// <param name="oldStatus">旧的会话状态</param>
        /// <param name="reason">状态变更的原因描述</param>
        public SessionStatusChangedEventArgs(string sessionId, SessionStatus newStatus, SessionStatus oldStatus, string reason = null) 
            : base(sessionId)
        {
            NewStatus = newStatus;
            OldStatus = oldStatus;
            Reason = reason;
        }
    }

    /// <summary>
    /// 会话消息接收事件参数
    /// </summary>
    public class SessionMessageReceivedEventArgs : SessionEventArgs
    {
        /// <summary>
        /// 获取接收到的消息数据
        /// </summary>
        public byte[] Message { get; }

        /// <summary>
        /// 获取远程端点
        /// </summary>
        public IPEndPoint RemoteEndPoint { get; }

        /// <summary>
        /// 构造函数
        /// </summary>
        /// <param name="sessionId">会话ID</param>
        /// <param name="message">接收到的消息数据</param>
        /// <param name="remoteEndPoint">远程端点</param>
        public SessionMessageReceivedEventArgs(string sessionId, byte[] message, IPEndPoint remoteEndPoint) 
            : base(sessionId)
        {
            Message = message;
            RemoteEndPoint = remoteEndPoint;
        }
    }
}