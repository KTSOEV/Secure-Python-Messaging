#!/usr/bin/env python3

import socket
import threading
import json
import time
import sys
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
import hashlib
import base64

class SecureMessengerServer:
    def __init__(self, host='localhost', port=8765):
        self.host = host
        self.port = port
        self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.clients = {}
        self.name_to_socket = {}
        self.name_to_pubkey = {}
        self.running = False
        
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        
    def serialize_public_key(self):
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    
    def deserialize_public_key(self, key_data):
        return serialization.load_pem_public_key(key_data, backend=default_backend())
    
    def decrypt_rsa(self, encrypted_data):
        try:
            return self.private_key.decrypt(
                encrypted_data,
                padding.OAEP(
                    mgf=padding.MGF1(algorithm=hashes.SHA256()),
                    algorithm=hashes.SHA256(),
                    label=None
                )
            )
        except Exception as e:
            return None
    
    def hash_message(self, message):
        return hashlib.sha256(message.encode()).hexdigest()
    
    def handle_client(self, client_socket, address):
        try:
            data = client_socket.recv(4096).decode('utf-8')
            client_info = json.loads(data)
            client_name = client_info.get('name', f'Client-{address[0]}')
            
            pub_key_data = base64.b64decode(client_info.get('public_key', ''))
            client_pub_key = self.deserialize_public_key(pub_key_data)
            
            my_pub_key = self.serialize_public_key()
            response = {
                'public_key': base64.b64encode(my_pub_key).decode('utf-8'),
                'status': 'connected'
            }
            client_socket.send(json.dumps(response).encode('utf-8'))
            
            self.clients[client_socket] = {
                'name': client_name,
                'pub_key': client_pub_key,
                'address': address
            }
            self.name_to_socket[client_name] = client_socket
            self.name_to_pubkey[client_name] = client_pub_key
            
            print(f"✓ {client_name} connected from {address}")
            
            notification = {
                'type': 'user_joined',
                'user': client_name,
                'timestamp': time.time()
            }
            self.broadcast(notification, exclude_client=client_socket)
            
            while self.running:
                try:
                    data = client_socket.recv(8192).decode('utf-8')
                    if not data:
                        break
                    
                    message = json.loads(data)
                    message['from'] = client_name
                    message['timestamp'] = time.time()
                    
                    recipient = message.get('to', None)
                    if recipient:
                        self.send_to_client(recipient, message)
                    else:
                        self.broadcast(message, exclude_client=client_socket)
                    
                except socket.error:
                    break
                    
        except Exception as e:
            pass
        finally:
            if client_socket in self.clients:
                client_name = self.clients[client_socket]['name']
                print(f"✗ {client_name} disconnected")
                
                notification = {
                    'type': 'user_left',
                    'user': client_name,
                    'timestamp': time.time()
                }
                self.broadcast(notification, exclude_client=client_socket)
                
                if client_name in self.name_to_socket:
                    del self.name_to_socket[client_name]
                if client_name in self.name_to_pubkey:
                    del self.name_to_pubkey[client_name]
                del self.clients[client_socket]
            client_socket.close()
    
    def broadcast(self, message, exclude_client=None):
        disconnected = []
        for client in self.clients:
            if client != exclude_client:
                try:
                    client.send(json.dumps(message).encode('utf-8'))
                except socket.error:
                    disconnected.append(client)
        
        for client in disconnected:
            if client in self.clients:
                del self.clients[client]
    
    def send_to_client(self, recipient_name, message):
        if recipient_name in self.name_to_socket:
            try:
                self.name_to_socket[recipient_name].send(json.dumps(message).encode('utf-8'))
            except socket.error:
                pass
        else:
            print(f"✗ User {recipient_name} not found")
    
    def start(self):
        try:
            self.socket.bind((self.host, self.port))
            self.socket.listen(5)
            self.running = True
            
            print(f"Server running on {self.host}:{self.port}")
            print(f"RSA-4096 encryption enabled")
            print(f"Waiting for connections...\n")
            
            while self.running:
                try:
                    client_socket, address = self.socket.accept()
                    client_thread = threading.Thread(
                        target=self.handle_client,
                        args=(client_socket, address),
                        daemon=True
                    )
                    client_thread.start()
                except socket.error:
                    break
                    
        except Exception as e:
            print(f"Error starting server: {e}")
        finally:
            self.stop()
    
    def stop(self):
        self.running = False
        if self.socket:
            self.socket.close()
        print("\nServer stopped")

if __name__ == '__main__':
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8765
    
    server = SecureMessengerServer(port=port)
    try:
        server.start()
    except KeyboardInterrupt:
        print("\nShutting down...")
        server.stop()
