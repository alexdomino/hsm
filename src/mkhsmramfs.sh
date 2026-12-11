#!/bin/bash

if [[ -f /opt/kernel/vmlinuz ]]
then
	kernel_release=6.12.115
else
	kernel_release=$(uname -r)
fi

fix_broken_symbolic_links()
{
	cd ${directory_mkhsmramfs}
	while :
	do
		broken_symbolic_links=0
		while IFS= read -r pathname
		do
			if [[ -n ${pathname} && $(ls -la ${pathname}) =~ [[:space:]]\-\>[[:space:]](.+)$ ]]
			then
				symbolic_link=${BASH_REMATCH[1]}
				if [[ ${symbolic_link:0:1} == / ]]
				then
					target=${symbolic_link}
				else
					directory_target=${pathname:1}
					target=${directory_target%/*}/${symbolic_link}
				fi
				process_pathname ${target}
				((broken_symbolic_links++))
			fi
		done <<< $(find -xdev -xtype l)
		if [[ ${broken_symbolic_links} == 0 ]]
		then
			break
		fi
	done
}

process_kernel_module()
{
	kernel_module=$1
	directory_firmware=/lib/firmware
	while IFS= read -r pathname
	do
		if [[ -n ${pathname} ]]
		then
			process_pathname ${directory_firmware}/${pathname}
		fi
	done <<< $(modinfo -F firmware -k ${kernel_release} ${kernel_module})
}

process_kernel_modules()
{
	directory_kernel_modules=/lib/modules/${kernel_release}
	while IFS= read -r pathname
	do
		if [[ -n ${pathname} ]]
		then
			process_pathname ${pathname}
		fi
	done <<< $(find ${directory_kernel_modules} -maxdepth 1 -type f)
	for kernel_module in ${kernel_modules[@]}
	do
		while IFS= read -r pathname
		do
			if [[ -n ${pathname} && ${pathname} =~ ^insmod[[:space:]](.+)$ ]]
			then
				pathname=${BASH_REMATCH[1]}
				kernel_module=${pathname##*/}f
				kernel_module=${kernel_module%%.*}
				process_pathname ${pathname}
				process_kernel_module ${kernel_module}
			fi
		done <<< $(modprobe --show-depends --set-version=${kernel_release} ${kernel_module})
	done
}

process_fs_item()
{
	fs_item=$1
	if [[ -e ${directory_mkhsmramfs}${fs_item} ]]
	then
		return 0
	fi
	if [[ -L ${fs_item} ]]
	then
		cp -fpP ${fs_item} ${directory_mkhsmramfs}${fs_item%/*}/
	elif [[ -d ${fs_item} ]]
	then
		mkdir -p ${directory_mkhsmramfs}${fs_item}
	elif [[ -f ${fs_item} ]]
	then
		cp -fpP ${fs_item} ${directory_mkhsmramfs}${fs_item%/*}/
	fi
}

parse_pathname()
{
	pathname_item=$1
	unset
	declare -a pathname_items
	while [[ ! -z ${pathname_item} ]]
	do
		pathname_items+=(${pathname_item})
		pathname_item=${pathname_item%/*}
	done
	for ((cnt = 0; cnt < ${#pathname_items[@]}; cnt++))
	do
		process_fs_item ${pathname_items[((${#pathname_items[@]} - cnt - 1))]}
	done
}

process_pathname()
{
	pathname=$1
	if [[ ! -e ${pathname} ]]
	then
		return 0
	fi
	parse_pathname ${pathname}
	if [[ ! -f ${pathname} || ! -x ${pathname} ]]
	then
		return 0
	fi
	while IFS= read -r pathname_so
	do
		if [[ -n ${pathname_so} && ${pathname_so} =~ (/.+)[[:space:]]\(0x[[:xdigit:]]+\)$ ]]
		then
			parse_pathname ${BASH_REMATCH[1]}
		fi
	done <<< $(ldd ${pathname})
}

process_pathnames()
{
	for pathname in ${pathnames[@]}
	do
		process_pathname ${pathname}
	done
}

directory_mkhsmramfs=/run/shm/mkhsmramfs.d
rm -fr ${directory_mkhsmramfs}
mkdir -p ${directory_mkhsmramfs}

cp -fpP /opt/hsm/init ${directory_mkhsmramfs}/

mkdir -p ${directory_mkhsmramfs}/dev
mkdir -p ${directory_mkhsmramfs}/proc
mkdir -p ${directory_mkhsmramfs}/run
mkdir -p ${directory_mkhsmramfs}/sys

mkdir -p ${directory_mkhsmramfs}/mnt
mkdir -p ${directory_mkhsmramfs}/tmp

unset pathnames
pathnames=(
	/usr/bin
	/usr/lib
	/usr/lib64
	/usr/sbin
)
process_pathnames

unset pathnames
pathnames=(
	/bin
	/lib
	/lib64
	/sbin
)
process_pathnames

unset pathnames
pathnames=(
	/etc/ld.so.cache
	/bin/bash
	/bin/uname
	/bin/echo
	/bin/mount
	/sbin/modprobe
	/bin/sleep
	/sbin/rfkill
	/sbin/wpa_supplicant
	/sbin/dhcpcd
	/opt/hsm/wpa_supplicant.conf
	/opt/hsm/digisign
	/opt/hsm/server
	/opt/hsm/client
	/opt/hsm/ca.crt
	/opt/hsm/server.crt
	/opt/hsm/server.key
)
process_pathnames

unset pathnames
kernel_modules=(
	xhci-pci
	rtl8xxxu
	iwlmvm
	ccm
)
process_kernel_modules

fix_broken_symbolic_links

cd ${directory_mkhsmramfs}
find . -type f | sort

cd ${directory_mkhsmramfs}
find . | cpio --quiet -H newc -o | gzip -9 -n > /opt/hsm/initrd.img

exit 0
