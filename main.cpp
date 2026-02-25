#include <fcntl.h>
#include <linux/kvm.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#include <array>
#include <cerrno>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <iostream>
#include <utility>

// Writing RAII so that we can put the FD in the stack instead of heap
class unique_fd
{
    int fd_ = -1;

public:
    explicit unique_fd(const int fd) : fd_{fd} {}

    // REmoving the copy constructor
    unique_fd(unique_fd &) = delete;

    // Removing the assign operator
    unique_fd &operator=(unique_fd &) = delete;

    // Setting up move semantics, by clearing old memory and forming the new memory
    unique_fd(unique_fd &&other) noexcept : fd_(std::exchange(other.fd_, -1)) {}

    unique_fd &operator=(unique_fd &&other) noexcept
    {
        if (this != &other)
            reset(std::exchange(other.fd_, -1));
        return *this;
    }

    ~unique_fd() noexcept { reset(); }

    // This function basically resets and frees the fd and optinoally assigns a new value
    void reset(const int fd = -1)
    {
        if (this->fd_ >= 0)
            ::close(fd_);
        fd_ = fd;
    }

    [[nodiscard]] int get() const noexcept { return this->fd_; }

    explicit operator bool() const noexcept { return this->fd_ >= 0; }
};

// Writing a wrapper RAII on mmap to keep it on the stack
class unique_mmap
{
    void *ptr_ = nullptr;
    std::size_t size_ = 0;

public:
    explicit unique_mmap(void *ptr, std::size_t size) : ptr_(ptr), size_(size) {}

    // REmoving the copy constructor
    unique_mmap(const unique_mmap &) = delete;

    // Removing the assign operator
    unique_mmap &operator=(const unique_mmap &) = delete;

    unique_mmap(unique_mmap &&other) noexcept
        : ptr_(std::exchange(other.ptr_, nullptr)), size_(std::exchange(other.size_, 0)) {}
    unique_mmap &operator=(unique_mmap &&other) noexcept
    {
        if (this != &other)
        {
            reset();
            this->ptr_ = std::exchange(other.ptr_, nullptr);
            this->size_ = std::exchange(other.size_, 0);
        }
        return *this;
    }
    ~unique_mmap() noexcept { reset(); }
    void reset()
    {
        if (ptr_ && ptr_ != MAP_FAILED)
            ::munmap(ptr_, size_);
        this->ptr_ = nullptr;
        this->size_ = 0;
    }
    [[nodiscard]] void *get() const noexcept { return this->ptr_; }
    explicit operator bool() const noexcept { return this->ptr_ != nullptr && this->ptr_ != MAP_FAILED; }
};

[[nodiscard]] inline bool ioctl_ok(const int fd, const unsigned long req, void *arg = nullptr)
{
    return ::ioctl(fd, req, arg) >= 0;
}

int main()
{
    auto kvm = unique_fd{::open("/dev/kvm", O_RDWR | O_CLOEXEC)};
    if (!kvm)
    {
        std::cerr << "open /dev/kvm: " << std::strerror(errno) << '\n';
        return 1;
    }

    auto vm = unique_fd{::ioctl(kvm.get(), KVM_CREATE_VM, 0)};
    if (!vm)
    {
        std::cerr << "KVM_CREATE_VM: " << std::strerror(errno) << '\n';
        return 1;
    }

    constexpr std::size_t mem_size = 0x1000;
    auto guest_mem = unique_mmap{
        ::mmap(nullptr, mem_size, PROT_READ | PROT_WRITE,
               MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE, -1, 0),
        mem_size};
    if (!guest_mem)
    {
        std::cerr << "mmap: " << std::strerror(errno) << '\n';
        return 1;
    }

    kvm_userspace_memory_region region{};
    region.slot = 0;
    region.flags = 0;
    region.guest_phys_addr = 0;
    region.memory_size = mem_size;
    // Casting from void* to uintptr_t
    region.userspace_addr = reinterpret_cast<std::uintptr_t>(guest_mem.get());

    if (!ioctl_ok(vm.get(), KVM_SET_USER_MEMORY_REGION, &region))
    {
        std::cerr << "KVM_SET_USER_MEMORY_REGION: " << std::strerror(errno) << '\n';
        return 1;
    }

    // Guest code
    constexpr std::array<std::byte, 6> code{{
        std::byte{0xB8}, std::byte{0x2A}, std::byte{0x00}, // mov eax, 42;
        std::byte{0x00}, std::byte{0x00}, std::byte{0xF4}  // hlt
    }};
    std::memcpy(guest_mem.get(), code.data(), code.size());

    // Create vCPU
    auto vcpu = unique_fd{::ioctl(vm.get(), KVM_CREATE_VCPU, 0)};
    if (!vcpu)
    {
        std::cerr << "KVM_CREATE_VCPU: " << std::strerror(errno) << '\n';
        return 1;
    }

    // Map vCPU run area
    const auto run_size = ::ioctl(kvm.get(), KVM_GET_VCPU_MMAP_SIZE, nullptr);
    if (run_size < 0)
    {
        std::cerr << "KVM_GET_VCPU_MMAP_SIZE: " << std::strerror(errno) << '\n';
        return 1;
    }

    auto run_area = unique_mmap{
        ::mmap(nullptr, run_size, PROT_READ | PROT_WRITE, MAP_SHARED, vcpu.get(), 0),
        static_cast<std::size_t>(run_size)};
    if (!run_area)
    {
        std::cerr << "mmap vcpu run: " << std::strerror(errno) << '\n';
        return 1;
    }
    auto *run = static_cast<kvm_run *>(run_area.get());

    // Setup segment registers
    kvm_sregs sregs{};
    if (!ioctl_ok(vcpu.get(), KVM_GET_SREGS, &sregs))
    {
        std::cerr << "KVM_GET_SREGS: " << std::strerror(errno) << '\n';
        return 1;
    }
    sregs.cs.base = 0;
    sregs.cs.selector = 0;
    if (!ioctl_ok(vcpu.get(), KVM_SET_SREGS, &sregs))
    {
        std::cerr << "KVM_SET_SREGS: " << std::strerror(errno) << '\n';
        return 1;
    }

    // Setup general registers
    kvm_regs regs{.rip = 0, .rflags = 0x2};
    if (!ioctl_ok(vcpu.get(), KVM_SET_REGS, &regs))
    {
        std::cerr << "KVM_SET_REGS: " << std::strerror(errno) << '\n';
        return 1;
    }

    // Run the VM
    if (!ioctl_ok(vcpu.get(), KVM_RUN, nullptr))
    {
        std::cerr << "KVM_RUN: " << std::strerror(errno) << '\n';
        return 1;
    }

    // Check result
    if (run->exit_reason == KVM_EXIT_HLT)
    {
        if (ioctl_ok(vcpu.get(), KVM_GET_REGS, &regs))
        {
            std::cout << "✓ KVM worked! EAX = " << regs.rax << '\n';
        }
    }
    else
    {
        std::cout << "✗ Unexpected exit reason: " << run->exit_reason << '\n';
    }

    return 0;
}
