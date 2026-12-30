use crate::{CONNECT, Client, DNS, SETUP};
use anyhow::{Context, Result, ensure};
use iroh::{
    Endpoint, EndpointId,
    endpoint::{Incoming, RecvStream, SendStream},
};
use std::{collections::HashMap, sync::Arc, time::Duration};
use tokio::{
    io::{self, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt},
    net::TcpStream,
    sync::Notify,
    task::JoinSet,
    time::timeout,
};

type Clients = HashMap<EndpointId, Client>;
type Channel = io::Join<RecvStream, SendStream>;

pub async fn serve(endpoint: Endpoint, clients: Clients) {
    let clients = Arc::new(clients);
    let mut tasks = JoinSet::new();
    loop {
        tokio::select! {
            Some(_)=tasks.join_next(),if !tasks.is_empty()=>{},
            next=endpoint.accept(),if tasks.len()<128=>{
                let Some(incoming)=next else{break;};
                tasks.spawn(handle(incoming,clients.clone()));
            }
        }
    }
}

async fn handle(incoming: Incoming, clients: Arc<Clients>) -> Result<()> {
    let conn = timeout(SETUP, async { incoming.await }).await??;
    let client = clients.get(&conn.remote_id()).context("unknown peer")?;
    let (send, recv) = timeout(SETUP, conn.accept_bi()).await??;
    let mut channel = io::join(recv, send);
    match timeout(SETUP, open(&mut channel, client)).await? {
        Ok(Some(mut tcp)) => {
            channel.write_u8(0).await?;
            let (mut rx, mut tx) = tcp.split();
            let (mut input, mut output) = channel.into_inner();
            {
                let activity = Notify::new();
                let transfer = async {
                    tokio::try_join!(
                        pump(&mut input, &mut tx, &activity),
                        pump(&mut rx, &mut output, &activity)
                    )
                };
                tokio::pin!(transfer);
                loop {
                    tokio::select! {
                        result=&mut transfer=>{result?;break;},
                        signal=timeout(Duration::from_secs(300),activity.notified())=>signal?,
                        _=conn.closed()=>return Ok(()),
                    }
                }
            }
            timeout(SETUP, output.stopped()).await??;
            return Ok(());
        }
        Ok(None) => {}
        Err(_) => channel.write_u8(1).await?,
    }
    let (_, mut send) = channel.into_inner();
    send.finish()?;
    timeout(SETUP, send.stopped()).await??;
    Ok(())
}

async fn open(channel: &mut Channel, client: &Client) -> Result<Option<TcpStream>> {
    let op = channel.read_u8().await?;
    let len = channel.read_u16().await? as usize;
    ensure!(
        (op == CONNECT && (3..=255).contains(&len)) || (op == DNS && len >= 12),
        "invalid peer frame"
    );
    let mut body = vec![0; len];
    channel.read_exact(&mut body).await?;
    if op == CONNECT {
        let port = u16::from_be_bytes([body[0], body[1]]);
        return Ok(Some(
            client.dial(std::str::from_utf8(&body[2..])?, port).await?,
        ));
    }
    let reply = client.forward(&body).await?;
    channel.write_u8(0).await?;
    channel.write_u16(reply.len().try_into()?).await?;
    channel.write_all(&reply).await?;
    Ok(None)
}

async fn pump(
    mut input: impl AsyncRead + Unpin,
    mut output: impl AsyncWrite + Unpin,
    activity: &Notify,
) -> io::Result<()> {
    let mut buf = vec![0; 16384];
    loop {
        let n = input.read(&mut buf).await?;
        if n == 0 {
            return output.shutdown().await;
        }
        output.write_all(&buf[..n]).await?;
        activity.notify_one();
    }
}
