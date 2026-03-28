#!/usr/bin/env python3
"""SOCKS5 protocol parser and builder."""
import struct
def client_greeting(methods=[0]):
    return bytes([5,len(methods)])+bytes(methods)
def server_choice(method=0):
    return bytes([5,method])
def connect_request(addr,port):
    req=bytes([5,1,0])
    try:
        parts=[int(p) for p in addr.split(".")];req+=bytes([1])+bytes(parts)
    except:
        req+=bytes([3,len(addr)])+addr.encode()
    req+=struct.pack(">H",port)
    return req
def parse_connect_request(data):
    ver,cmd,_,atype=data[0],data[1],data[2],data[3]
    if atype==1: addr=".".join(str(b) for b in data[4:8]);port=struct.unpack(">H",data[8:10])[0]
    elif atype==3: alen=data[4];addr=data[5:5+alen].decode();port=struct.unpack(">H",data[5+alen:7+alen])[0]
    else: addr="?";port=0
    return {"version":ver,"command":cmd,"address":addr,"port":port}
def connect_response(status=0,addr="0.0.0.0",port=0):
    resp=bytes([5,status,0,1])
    resp+=bytes(int(p) for p in addr.split("."))+struct.pack(">H",port)
    return resp
if __name__=="__main__":
    g=client_greeting([0,2]);assert g==bytes([5,2,0,2])
    req=connect_request("example.com",443)
    parsed=parse_connect_request(req)
    assert parsed["address"]=="example.com" and parsed["port"]==443
    print(f"SOCKS5 connect: {parsed}")
    req2=connect_request("192.168.1.1",80)
    parsed2=parse_connect_request(req2)
    assert parsed2["address"]=="192.168.1.1"
    print(f"SOCKS5 IPv4: {parsed2}")
    print("SOCKS5 parser OK")
