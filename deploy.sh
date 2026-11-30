#!/bin/bash
cd ~/attendance-app
git pull origin main
npm install --omit=dev
pm2 restart attendance || pm2 start server.js --name attendance
pm2 save
