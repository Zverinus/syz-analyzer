# syz-analyzer - analyzing tool for syzkaller
sudo ./syz-analyze -address=10.10.2.95:8000 -configs=my2.cfg -data=data8,json
[![CI Status](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer//badges/master/pipeline.svg)](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer//badges/master/pipeline.svg)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)

[`syzkaller`](https://github.com/google/syzkaller) is an unsupervised coverage-guided kernel fuzzer.

`syz-analyzer` is a tool for analyzing syzkaller programs. In short, it creates virtual machines and run `syz-lang` programms on them. Execution results and coverage info are collected and can be anlayzed. New programs and new virtual machines can be added during runtime via http server api.

Content:
* [Installation](#installation)
* [VM Setup](#vm-setup)
* [Usage](#how-to-use-syz-analyzer)
* [API](#api)
* [Known issues](#known-issues)

## Documentation

### Installation

`syz-analyzer` is written in [Go](https://golang.org/), and Go 1.20+ toolchain is required for build.
The toolchain can be installed with:
```
wget https://dl.google.com/go/go1.21.4.linux-amd64.tar.gz
tar -xf go1.21.4.linux-amd64.tar.gz
export GOROOT=`pwd`/go
export PATH=$GOROOT/bin:$PATH
```

See [Go: Download and install](https://golang.org/doc/install) for other options.

To download and build `syz-analyzer`:

```
git clone https://gitlab.ispras.ru/p.nikulshin/syz-analyzer.git
cd syz-analyzer
make syz-analyzer executor
```

As the result compiled binaries should appear in the `bin/` directory.

### VM Setup
Syz-analyzer performs programs analyzing on worker virtual machines.
These worker enviroments are referred to as VMs.
Out-of-the-box syz-analyzer supports QEMU.
These are the generic requirements for a syz-analyzer VM:

* The analyzing processes communicate with the outside world, so the VM image needs to include
networking support.
* The program files for the analyzing processes are transmitted into the VM using SSH, so the VM image
needs a running SSH server.
* The VM's should be able to do `ssh -i $SSHID -p $PORT root@localhost` without being prompted for a password (where `SSHID` is the SSH
identification file and `PORT` is the port that is specified in the pool's configuration
file).

To use QEMU syz-analyzer VMs you have to install QEMU on your host system, see [QEMU docs](https://wiki.qemu.org/Manual) for details. The [create-image.sh](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer/-/blob/master/tools/create-image.sh) script can be used to create a suitable Linux image.

Some instructions for a particular kernel architecture can be found on this pages:
* [Setup: Ubuntu host, QEMU vm, x86-64 kernel](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer/-/blob/master/docs/linux/setup_ubuntu-host_qemu-vm_x86-64-kernel.md)
* [Setup: Linux host, QEMU vm, arm64 kernel](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer/-/blob/master/docs/linux/setup_linux-host_qemu-vm_arm64-kernel.md)
* [Setup: Linux host, QEMU vm, arm kernel](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer/-/blob/master/docs/linux/setup_linux-host_qemu-vm_arm-kernel.md)
* [Setup: Linux host, QEMU vm, riscv64 kernel](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer/-/blob/master/docs/linux/setup_linux-host_qemu-vm_riscv64-kernel.md)

For more information you can read [syzkaller docs](https://github.com/google/syzkaller/blob/master/README.md).

### How to use `syz-analyzer`
After cloning the repository (see how [here](#installation)), build the tool as:

```
make syz-analyzer executor
```

To start using the tool, separate configuration files need to be created for
each kernel you want to include in the verification. 

An example of Linux config file:

```
{
    "name": "config-2",
    "target": "linux/amd64",    
    "http": "127.0.0.1:56741",
    "workdir":"/home/pavel/syz-analyze/workdir",
    "kernel_obj": "/home/pavel/kernel",
    "image": "/home/pavel/tools/stretch.img",
    "sshkey": "/home/pavel/tools/stretch.id_rsa",
    "syzkaller": "/home/pavel/syz-analyze",
    "procs": 1,
    "type": "qemu",
    "vm": {        
        "count": 4,
        "kernel": "/home/pavel/kernel/arch/x86/boot/bzImage",        
        "cmdline": "net.ifnames=0",
        "cpu": 1,        
        "mem": 1024
    }
}
```

 The configuration files are identical to those used by `syz-manager`.

Start `syz-analyzer` as:
```
./bin/linux_amd64/syz-analyze -configs=kernel0.cfg,kernel1.cfg repro0.syz repro1.syz
```
`syz-analyzer` also has some flags:
* configs - list of paths to virtual machines config files.
* address - address for the http server (default: `127.0.0.1:8080`)
* data - path to the current json file data (default: `empty`).
* update - determines how often the data from `data` variable will be overwritten (in seconds) (for example: once in 30 seconds) (defaul: `never`).
* repeat - determines how many times passed reproducers will be run on each virtual machine (default: `infinite`).
* debug - print debug info from virtual machines. If active, only one virtual machine will be run (default: `false`).

Example of working script that we are currently using:

```
./syz-analyze -configs=my0.cfg,my1.cfg,my2.cfg -data=data.json -update=300 -address=127.0.0.1:8080
```

### API
`syz-analyzer` gives an api for runtime interaction. Http server can be touched with `http://address` address.

Basically, we recommend to use this tool with [web representation](https://gitlab.ispras.ru/p.nikulshin/syz-analyzer-web) for higher efficiency and easier interaction.

### Known issues
There are some issues that we have found, but haven't fixed yet:
- [ ] VM's configs which were added during runtime won't be saved after tool stop/restart.
- [ ] You have added some configs during runtime. If you restart the tool and try to add them again, you will get an exception because kernel directory from previous run won't be deleted. Fix: delete all kernel's directories in working directory.
- [ ] If you try to add a new config while the previous one hasn't been built, you will get an exception. We need some time (approximately 20 minutes) to build and run a new kernel image. Fix: wait until previous config has been built.
- [ ] Terminal is cleared every time page is updated.