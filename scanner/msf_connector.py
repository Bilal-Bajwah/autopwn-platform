from pymetasploit3.msfrpc import MsfRpcClient
from config import MSF_RPC_HOST, MSF_RPC_PORT, MSF_RPC_SSL

def get_msf_client(password):
    """
    Connects to msfrpcd and returns an MsfRpcClient instance.
    password: the password you set when starting msfrpcd
              (msfrpcd -P <password> -S)
    """
    client = MsfRpcClient(
        password,
        server=MSF_RPC_HOST,
        port=MSF_RPC_PORT,
        ssl=MSF_RPC_SSL
    )
    return client


def test_connection(password):
    """Quick sanity check: connects and lists loaded exploit module count."""
    try:
        client = get_msf_client(password)
        core_version = client.core.version
        return {
            "connected": True,
            "version_info": core_version
        }
    except Exception as e:
        return {
            "connected": False,
            "error": str(e)
        }
