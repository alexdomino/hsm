#!/bin/bash

task=$1

kernel_release=6.12.115
directory_kernel=/opt/kernel
directory_source_code=${directory_kernel}/linux-${kernel_release}

if [[ ${task} == prerequisites ]]
then
	apt-get update
	apt-get upgrade
	apt-get install -y make
	apt-get install -y gcc
	apt-get install -y libelf-dev
	apt-get install -y flex
	apt-get install -y bison
	apt-get install -y libncurses-dev
	apt-get install -y bc
	apt-get install -y libssl-dev
	apt-get clean
elif [[ ${task} == download ]]
then
	directory_mklinux=/run/shm/mklinux.d
	rm -fr ${directory_mklinux}
	mkdir -p ${directory_mklinux}
	wget https://cdn.kernel.org/pub/linux/kernel/v6.x/linux-${kernel_release}.tar.gz
	rm -fr ${directory_source_code}
	mkdir -p ${directory_kernel}
	tar --extract --file=./linux-${kernel_release}.tar.gz --directory=${directory_kernel}
	cd ${HOME}
	rm -fr ${directory_mklinux}
elif [[ ${task} == defconfig ]]
then
	cd ${directory_source_code}
	make mrproper
	make defconfig
elif [[ ${task} == menuconfig ]]
then
	cd ${directory_source_code}
	make olddefconfig
	make menuconfig
elif [[ ${task} == build ]]
then
	cd ${directory_source_code}
	make all
elif [[ ${task} == install ]]
then
	cd ${directory_source_code}
	rm -fr /lib/modules/${kernel_release}
	make modules_install
	rm -fv /lib/modules/${kernel_release}/build
	cp -fpPv ./arch/x86/boot/bzImage /opt/kernel/vmlinuz
else
	echo "Usage: mklinux.sh <TASK>"
	echo "TASKS"
	echo "    prerequisites"
	echo "        install the required packages"
	echo "    download"
	echo "        download the linux kernel release tarball"
	echo "    defconfig"
	echo "        create a ./.config file by using the default symbol values"
	echo "    menuconfig"
	echo "        configure the kernel using text based menu"
	echo "    build"
	echo "        build the kernel"
	echo "    install"
	echo "        install the kernel"
	echo "EXAMPLE"
	echo "    The following example will launch text based configuration menu"
	echo "        mklinux.sh menuconfig"
fi

exit 0
