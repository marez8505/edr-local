#!/bin/bash
set -e
cd /c/Users/User/Projects/edr-local
source venv/Scripts/activate

echo "Waiting for server to start..."
for i in {1..30}; do
  if curl -s http://127.0.0.1:8743/api/auth/status > /dev/null; then
    echo "Server is up"
    break
  fi
  sleep 1
done

if ! curl -s http://127.0.0.1:8743/api/auth/status > /dev/null; then
  echo "Server did not start in time"
  exit 1
fi

# Set up password if not already set
echo "Setting up password..."
curl -X POST http://127.0.0.1:8743/api/auth/setup -H "Content-Type: application/json" -d '{"password":"testpassword123","confirm":"testpassword123"}' -o /tmp/setup.out 2>/dev/null || true
echo "Setup result:"
cat /tmp/setup.out
echo ""

# Login
echo "Logging in..."
curl -X POST http://127.0.0.1:8743/api/auth/login -H "Content-Type: application/json" -d '{"password":"testpassword123"}' -c /tmp/cookies.txt -o /tmp/login.out 2>/dev/null
echo "Login result:"
cat /tmp/login.out
echo ""

# Learn baseline
echo "Learning baseline..."
curl -X POST http://127.0.0.1:8743/api/baseline/learn -b /tmp/cookies.txt -c /tmp/cookies.txt -o /tmp/baseline.out 2>/dev/null
echo "Baseline learn result:"
cat /tmp/baseline.out
echo ""

# Baseline status
echo "Getting baseline status..."
curl -X GET http://127.0.0.1:8743/api/baseline/status -b /tmp/cookies.txt -c /tmp/cookies.txt -o /tmp/baseline_status.out 2>/dev/null
echo "Baseline status:"
cat /tmp/baseline_status.out
echo ""

# Dashboard summary
echo "Getting dashboard summary..."
curl -X GET http://127.0.0.1:8743/api/dashboard/summary -b /tmp/cookies.txt -c /tmp/cookies.txt -o /tmp/dashboard.out 2>/dev/null
echo "Dashboard summary:"
cat /tmp/dashboard.out
echo ""

echo "Test completed successfully."
