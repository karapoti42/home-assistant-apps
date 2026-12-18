#!/usr/bin/with-contenv bashio
# Start the Scanner with the settings Home Assistant gives it.

old=/share/netmon/netmon.db
if [ ! -e /data/netmon.db ] && [ -e "$old" ]; then
  bashio::log.info "Importing Devices from $old"
  # Copy then rename, so an interrupted copy is not mistaken for a finished one.
  cp "$old" /data/netmon.db.part || bashio::exit.nok "Could not import $old"
  mv /data/netmon.db.part /data/netmon.db
fi

export NETMON_DB=/data/netmon.db
NETMON_PORT=$(bashio::app.ingress_port)
export NETMON_PORT
# The address of Home Assistant's ingress proxy, which checks the login.
export NETMON_ONLY_CLIENT=172.30.32.2
if bashio::config.has_value subnet; then
  NETMON_SUBNET=$(bashio::config subnet)
  export NETMON_SUBNET
fi

exec netmon
