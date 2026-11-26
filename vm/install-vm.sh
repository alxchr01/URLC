#!/bin/bash

sudo apt update
sudo apt install -y openssh-server firefox

mkdir -p ~/urlc
chmod +x ~/urlc/*.sh

sudo systemctl enable --now ssh

echo "VM setup complete."