#!/usr/bin/env python3

import socket
import threading
import json
import base64
import sys
import time
from cryptography.hazmat.primitives.asymmetric import rsa, padding
from cryptography.hazmat.primitives import serialization, hashes
from cryptography.hazmat.backends import default_backend
from cryptography.fernet import Fernet
import hashlib

class SecureMessengerClient:
    def __init__(self, name, host='localhost', port=8765):
        self.name = name
        self.host = host
        self.port = port
        self.socket = None
        self.server_public_key = None
        self.running = False
        self.current_chat = None
        self.new_message_flag = False
        
        self.private_key = rsa.generate_private_key(
            public_exponent=65537,
            key_size=4096,
            backend=default_backend()
        )
        self.public_key = self.private_key.public_key()
        
        self.aes_key = Fernet.generate_key()
        self.cipher_suite = Fernet(self.aes_key)
        
    def serialize_public_key(self):
        return self.public_key.public_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PublicFormat.SubjectPublicKeyInfo
        )
    
    def deserialize_public_key(self, key_data):
        return serialization.load_pem_public_key(key_data, backend=default_backend())
    
    def connect(self):
        try:
            self.socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.socket.connect((self.host, self.port))
            
            pub_key_data = self.serialize_public_key()
            initial_data = {
                'name': self.name,
                'public_key': base64.b64encode(pub_key_data).decode('utf-8')
            }
            self.socket.send(json.dumps(initial_data).encode('utf-8'))
            
            response = json.loads(self.socket.recv(8192).decode('utf-8'))
            server_pub_key_data = base64.b64decode(response['public_key'])
            self.server_public_key = self.deserialize_public_key(server_pub_key_data)
            
            if response['status'] == 'connected':
                return True
            return False
                
        except Exception as e:
            return False
    
    def listen_for_messages(self):
        while self.running:
            try:
                data = self.socket.recv(8192).decode('utf-8')
                if not data:
                    break
                
                message = json.loads(data)
                message_type = message.get('type', 'message')
                
                if message_type == 'user_joined':
                    print(f"\n[{time.strftime('%H:%M:%S')}] {message['user']} joined")
                    self.new_message_flag = True
                    
                elif message_type == 'user_left':
                    print(f"\n[{time.strftime('%H:%M:%S')}] {message['user']} left")
                    self.new_message_flag = True
                    
                elif message_type == 'message':
                    sender = message.get('from', 'Unknown')
                    text = message.get('text', '')
                    timestamp = message.get('timestamp', time.time())
                    
                    is_to_me = message.get('to') == self.name
                    is_from_me = sender == self.name
                    has_recipient = message.get('to') is not None
                    
                    if is_to_me or is_from_me or not has_recipient:
                        time_str = time.strftime("%H:%M:%S", time.localtime(timestamp))
                        
                        if has_recipient:
                            if sender == self.name:
                                print(f"\n[{time_str}] You → {message['to']}: {text}")
                            else:
                                print(f"\n[{time_str}] {sender} → You: {text}")
                        else:
                            print(f"\n[{time_str}] {sender}: {text}")
                        
                        self.new_message_flag = True
                    
            except json.JSONDecodeError:
                continue
            except socket.error:
                break
            except Exception:
                pass
    
    def send_message(self, text, recipient=None):
        try:
            message = {
                'type': 'message',
                'text': text,
                'timestamp': time.time()
            }
            
            if recipient:
                message['to'] = recipient
            
            self.socket.send(json.dumps(message).encode('utf-8'))
            return True
            
        except Exception:
            return False
    
    def start(self):
        if not self.connect():
            print("Failed to connect to server")
            return
        
        self.running = True
        listener_thread = threading.Thread(target=self.listen_for_messages, daemon=True)
        listener_thread.start()
        
        print(f"Connected as {self.name}")
        print("Type someone's name to start chat, or message for everyone")
        print("/help for commands\n")
        
        try:
            while self.running:
                prompt = f"Chat with {self.current_chat}: " if self.current_chat else "Message: "
                user_input = input(prompt).strip()
                
                if not user_input:
                    continue
                    
                if user_input == '/exit':
                    break
                elif user_input == '/help':
                    print("\nCommands:")
                    print("  Type a name to start private chat")
                    print("  Type @<name> to go back to chat with that person")
                    print("  Type /general to chat with everyone")
                    print("  Type /exit to quit")
                    print()
                elif user_input.startswith('@'):
                    name = user_input[1:].strip()
                    if name:
                        self.current_chat = name
                        print(f"Now chatting with {name}\n")
                elif user_input == '/general':
                    self.current_chat = None
                    print("Chatting with everyone\n")
                else:
                    if self.current_chat:
                        self.send_message(user_input, self.current_chat)
                    else:
                        self.send_message(user_input)
                    
        except KeyboardInterrupt:
            pass
        except EOFError:
            pass
        finally:
            self.stop()
    
    def stop(self):
        self.running = False
        if self.socket:
            self.socket.close()
        print("\nDisconnected")

if __name__ == '__main__':
    if len(sys.argv) < 2:
        print("Usage: python client.py <name> [server] [port]")
        sys.exit(1)
    
    name = sys.argv[1]
    host = sys.argv[2] if len(sys.argv) > 2 else 'localhost'
    port = int(sys.argv[3]) if len(sys.argv) > 3 else 8765
    
    client = SecureMessengerClient(name, host, port)
    client.start()
